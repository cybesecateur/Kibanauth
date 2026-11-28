# KibanaPlaywright

Utiliser Kibana « comme une API » quand l'API n'est pas accessible directement :
Playwright pilote Edge pour obtenir la session SSO, puis les requêtes sont envoyées
vers `/internal/search/{es|ese}` (comme Discover) avec les cookies du navigateur.

## Prérequis

- .NET 8 SDK (pour compiler)
- Microsoft Edge sur le poste (aucun navigateur à installer via Playwright)

## Configuration

| Variable | Rôle | Exemple |
|---|---|---|
| `KIBANA_URL` | URL de base avec le basePath custom | `https://intranet.exemple.fr/outils/kibana` |
| `KIBANA_SEARCH_STRATEGY` | `ese` (async search) ou `es` | `ese` |
| `KIBANA_INDEX` | Index ou pattern | `logs-*` |
| `KIBANA_AUTH_ALLOWLIST` | Domaines pour l'auth Windows intégrée | `*.exemple.fr` |
| `KIBANA_HEADLESS` | `1` pour masquer le navigateur | `1` |

Pour trouver la bonne stratégie et le bon format : ouvre Discover, F12 > Réseau,
filtre sur `internal/search` et regarde l'URL, les en-têtes et le corps envoyés.
Pour Kibana 7.x, passe `InternalApiVersion = null` dans `KibanaOptions`.

## Lancer

```powershell
$env:KIBANA_URL = "https://intranet.exemple.fr/outils/kibana"
dotnet run
```

La première fois, le navigateur s'ouvre : laisse le SSO se faire (ou connecte-toi).
Les cookies sont conservés dans `%LOCALAPPDATA%\KibanaPlaywright\edge-profile`.

## Distribuer (sans rien installer sur les postes)

```powershell
dotnet publish -c Release -r win-x64 --self-contained true -o publish
```

Livre le dossier `publish/` complet (avec le sous-dossier `.playwright`).

## Utilisation dans ton code

```csharp
await using var kibana = await KibanaClient.ConnectAsync(new() { BaseUrl = "https://.../kibana" });
JsonElement es = await kibana.SearchAsync("logs-*", new { size = 10, query = new { match_all = new { } } });
// es = réponse Elasticsearch brute (hits, aggregations...)
```

`PostJsonAsync(path, payload)` permet d'appeler n'importe quel autre endpoint Kibana.

> Les routes `/internal` ne sont pas une API publique : leur format peut changer
> entre deux versions de Kibana.
