using System.Text.Json;
using KibanaPlaywright;

// Configuration : variables d'environnement (ou valeurs par défaut à adapter)
var options = new KibanaOptions
{
    BaseUrl = (Environment.GetEnvironmentVariable("KIBANA_URL")
               ?? "https://intranet.exemple.fr/outils/kibana").TrimEnd('/'),
    Strategy = Environment.GetEnvironmentVariable("KIBANA_SEARCH_STRATEGY") ?? "ese",
    AuthServerAllowlist = Environment.GetEnvironmentVariable("KIBANA_AUTH_ALLOWLIST"),
    Headless = Environment.GetEnvironmentVariable("KIBANA_HEADLESS") == "1"
};

var index = Environment.GetEnvironmentVariable("KIBANA_INDEX") ?? "logs-*";

await using var kibana = await KibanaClient.ConnectAsync(options);
Console.WriteLine("Connecté à Kibana.");

// ---------------------------------------------------------------------------
// Requête 1 : hôtes ayant le plus d'erreurs sur la dernière heure
// (adapte les noms de champs : log.level, host.name, @timestamp)
// ---------------------------------------------------------------------------
var r1 = await kibana.SearchAsync(index, new
{
    size = 0,
    query = new
    {
        @bool = new
        {
            filter = new object[]
            {
                new { term = new Dictionary<string, object> { ["log.level"] = "error" } },
                new { range = new Dictionary<string, object> { ["@timestamp"] = new { gte = "now-1h" } } }
            }
        }
    },
    aggs = new
    {
        par_hote = new { terms = new { field = "host.name", size = 5 } }
    }
});

var buckets = r1.GetProperty("aggregations").GetProperty("par_hote").GetProperty("buckets");
if (buckets.GetArrayLength() == 0)
{
    Console.WriteLine("Aucune erreur sur la dernière heure.");
    return;
}

Console.WriteLine("Top hôtes en erreur :");
foreach (var b in buckets.EnumerateArray())
    Console.WriteLine($"  {b.GetProperty("key").GetString()} : {b.GetProperty("doc_count").GetInt64()}");

// ---------------------------------------------------------------------------
// Requête 2 : dépend du résultat de la 1 -> derniers logs de l'hôte le plus en erreur
// ---------------------------------------------------------------------------
var topHost = buckets[0].GetProperty("key").GetString()!;

var r2 = await kibana.SearchAsync(index, new
{
    size = 20,
    sort = new object[] { new Dictionary<string, object> { ["@timestamp"] = new { order = "desc" } } },
    query = new
    {
        @bool = new
        {
            filter = new object[]
            {
                new { term = new Dictionary<string, object> { ["host.name"] = topHost } },
                new { term = new Dictionary<string, object> { ["log.level"] = "error" } }
            }
        }
    }
});

Console.WriteLine($"\nDernières erreurs sur {topHost} :");
foreach (var hit in r2.GetProperty("hits").GetProperty("hits").EnumerateArray())
{
    var src = hit.GetProperty("_source");
    var ts = src.TryGetProperty("@timestamp", out var t) ? t.GetString() : "?";
    var msg = src.TryGetProperty("message", out var m) ? m.GetString() : src.ToString();
    Console.WriteLine($"  [{ts}] {msg}");
}

// Résultat brut exportable
File.WriteAllText("derniere-reponse.json",
    JsonSerializer.Serialize(r2, new JsonSerializerOptions { WriteIndented = true }));
