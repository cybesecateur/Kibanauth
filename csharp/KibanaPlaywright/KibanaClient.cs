using System.Text.Json;
using Microsoft.Playwright;

namespace KibanaPlaywright;

/// <summary>Options de connexion à Kibana.</summary>
public sealed record KibanaOptions
{
    /// <summary>URL de base de Kibana, basePath custom inclus, sans slash final.
    /// Ex. : https://intranet.exemple.fr/outils/kibana</summary>
    public required string BaseUrl { get; init; }

    /// <summary>Stratégie de recherche utilisée par Discover : "es" ou "ese" (async search).
    /// Regarde l'URL appelée dans F12 > Réseau : /internal/search/es ou /internal/search/ese.</summary>
    public string Strategy { get; init; } = "ese";

    /// <summary>Valeur de l'en-tête elastic-api-version (Kibana 8.x récents).
    /// Mettre null pour Kibana 7.x.</summary>
    public string? InternalApiVersion { get; init; } = "1";

    /// <summary>Dossier du profil Edge dédié (conserve les cookies SSO entre deux exécutions).</summary>
    public string ProfileDir { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "KibanaPlaywright", "edge-profile");

    /// <summary>false pour voir le navigateur (pratique pour la première connexion SSO).</summary>
    public bool Headless { get; init; } = false;

    /// <summary>Domaines autorisés pour l'auth Windows intégrée (Kerberos/NTLM), ex. "*.exemple.fr".</summary>
    public string? AuthServerAllowlist { get; init; }

    /// <summary>Temps max laissé pour la connexion SSO (y compris une saisie manuelle).</summary>
    public int LoginTimeoutMs { get; init; } = 120_000;

    /// <summary>Intervalle de polling quand une recherche asynchrone est encore en cours.</summary>
    public int PollIntervalMs { get; init; } = 500;
}

public sealed class KibanaException(int status, string body)
    : Exception($"Kibana a répondu {status} : {body}")
{
    public int Status { get; } = status;
    public string Body { get; } = body;
}

/// <summary>
/// Utilise Kibana "comme une API" : Edge est piloté par Playwright pour obtenir la session SSO,
/// puis les requêtes sont envoyées avec les cookies du navigateur via context.APIRequest.
/// </summary>
public sealed class KibanaClient : IAsyncDisposable
{
    private readonly KibanaOptions _options;
    private readonly IPlaywright _playwright;
    private readonly IBrowserContext _context;
    private readonly IPage _page;

    private KibanaClient(KibanaOptions options, IPlaywright playwright, IBrowserContext context, IPage page)
    {
        _options = options;
        _playwright = playwright;
        _context = context;
        _page = page;
    }

    public static async Task<KibanaClient> ConnectAsync(KibanaOptions options)
    {
        var playwright = await Playwright.CreateAsync();

        var args = new List<string>();
        if (options.AuthServerAllowlist is not null)
            args.Add($"--auth-server-allowlist={options.AuthServerAllowlist}");

        var context = await playwright.Chromium.LaunchPersistentContextAsync(options.ProfileDir, new()
        {
            Channel = "msedge", // Edge installé sur le poste : rien à embarquer
            Headless = options.Headless,
            Args = args
        });

        var page = context.Pages.FirstOrDefault() ?? await context.NewPageAsync();
        var client = new KibanaClient(options, playwright, context, page);
        await client.LoginAsync();
        return client;
    }

    /// <summary>Ouvre Kibana et attend que le SSO ait abouti (URL en /app/...).</summary>
    public async Task LoginAsync()
    {
        var appPrefix = $"{_options.BaseUrl}/app/";
        await _page.GotoAsync($"{_options.BaseUrl}/app/home");
        await _page.WaitForURLAsync(
            url => url.StartsWith(appPrefix, StringComparison.OrdinalIgnoreCase),
            new() { Timeout = _options.LoginTimeoutMs });
    }

    /// <summary>
    /// Recherche Elasticsearch via /internal/search/{strategy}, comme le fait Discover.
    /// Renvoie le "rawResponse" (réponse Elasticsearch brute : hits, aggregations...).
    /// </summary>
    public async Task<JsonElement> SearchAsync(string index, object body, CancellationToken ct = default)
    {
        var payload = new { @params = new { index, body } };
        var path = $"/internal/search/{_options.Strategy}";

        var response = await PostJsonAsync(path, payload);

        // Recherche asynchrone (stratégie "ese") : on relance avec l'id tant que c'est en cours.
        while (IsRunning(response))
        {
            ct.ThrowIfCancellationRequested();
            var id = response.GetProperty("id").GetString()
                     ?? throw new InvalidOperationException("Recherche en cours sans id.");
            await Task.Delay(_options.PollIntervalMs, ct);
            response = await PostJsonAsync($"{path}/{Uri.EscapeDataString(id)}", payload);
        }

        if (!response.TryGetProperty("rawResponse", out var raw))
            throw new InvalidOperationException($"Réponse inattendue : {response}");
        return raw.Clone();
    }

    /// <summary>POST JSON générique vers n'importe quel endpoint Kibana (chemin relatif au basePath).</summary>
    public Task<JsonElement> PostJsonAsync(string path, object payload) =>
        SendAsync(path, payload, retried: false);

    private async Task<JsonElement> SendAsync(string path, object payload, bool retried)
    {
        var response = await _context.APIRequest.PostAsync(_options.BaseUrl + path, new()
        {
            Headers = BuildHeaders(),
            Data = JsonSerializer.Serialize(payload)
        });

        // Session expirée : on relance le SSO puis on rejoue une fois.
        if (response.Status == 401 && !retried)
        {
            await LoginAsync();
            return await SendAsync(path, payload, retried: true);
        }

        var text = await response.TextAsync();
        if (!response.Ok)
            throw new KibanaException(response.Status, text);

        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.Clone();
    }

    private Dictionary<string, string> BuildHeaders()
    {
        var headers = new Dictionary<string, string>
        {
            ["Content-Type"] = "application/json",
            ["kbn-xsrf"] = "true",                    // obligatoire pour les POST
            ["x-elastic-internal-origin"] = "Kibana"  // requis pour les routes /internal en 8.x
        };
        if (_options.InternalApiVersion is not null)
            headers["elastic-api-version"] = _options.InternalApiVersion;
        return headers;
    }

    private static bool IsRunning(JsonElement response) =>
        response.TryGetProperty("isRunning", out var running) && running.ValueKind == JsonValueKind.True;

    public async ValueTask DisposeAsync()
    {
        await _context.CloseAsync();
        _playwright.Dispose();
    }
}
