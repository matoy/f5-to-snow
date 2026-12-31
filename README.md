# F5 & Azure Load Balancer → ServiceNow CMDB

Scripts PowerShell 7+ permettant de synchroniser les **LB Services**, **LB Pools** et leurs **relations CMDB** vers **ServiceNow** (Table API + OAuth2 PKCE) depuis :
- **F5 BIG-IP LTM** : [Sync-F5ToServiceNow.ps1](Sync-F5ToServiceNow.ps1)
- **Azure Load Balancer (L4) & Application Gateway (L7)** : [Sync-AzureLbToServiceNow.ps1](Sync-AzureLbToServiceNow.ps1)

Les deux scripts partagent le même moteur ServiceNow / CMDB / Reporting dans [lib/SnowCmdbSync.psm1](lib/SnowCmdbSync.psm1).

## Prérequis communs

- **PowerShell 7+** (`pwsh`)
- Accès HTTPS vers l'instance ServiceNow (`https://<instance>.service-now.com`)
- **Application OAuth2 ServiceNow** configurée en **Public Client** :
  - Flux : **Authorization Code + PKCE** (`S256`)
  - Redirect URI : `http://localhost:8400/callback` (ou autre URL via `-RedirectUri`)
- **Droits ServiceNow** :
  - Lecture / Création / Mise à jour : `cmdb_ci_lb_service`, `cmdb_ci_lb_pool`
  - Lecture / Création / Suppression : `cmdb_rel_ci`
  - Lecture : `cmdb_rel_type`, `cmdb_ci_netgear`, `cmdb_ci_cmp_resource`, `cmdb_ci_cloud_load_balancer`, `cmdb_ci_server`, `cmdb_ci_ip_address` (et `cmdb_ci_lb_service` pour les membres de type LB service ; `sys_choice` / `sys_dictionary` en option pour résoudre `load_balancing_method`)

> **Note Windows** : `HttpListener` sur `http://localhost:<port>/callback/` fonctionne généralement sans droits administrateur. Si une erreur ACL survient :
> ```powershell
> netsh http add urlacl url=http://localhost:8400/callback/ user="$env:USERDOMAIN\$env:USERNAME"
> ```

### Prérequis additionnels F5
- Accès HTTPS vers `https://<F5Fqdn>/mgmt/...` et identifiants TMOS (`Get-Credential` ou `-F5Credential`).
- Détection automatique des pools référencés par : pool par défaut du VS, LTM Policies, iRules statiques, et **F5 APM** (`Access Profile` → `Access Policy` + macros récursives → `policy-item` → `agent/resource-assign` → `rules[].pool`, silencieux si APM n'est pas provisionné).

### Prérequis additionnels Azure
- Modules PowerShell : `Az.Accounts`, `Az.ResourceGraph` (et `Az.Network` en best-effort pour les NICs VMSS Uniform).
- Compte Azure avec rôle **Reader** sur les souscriptions ciblées : le script réutilise le contexte `Az.Accounts` existant, détecte automatiquement un token expiré (ou un changement de `-TenantId`), et relance `Connect-AzAccount` même en mode `-WhatIf` sans prompt de sélection de souscription (`LoginExperienceV2` désactivé temporairement au scope `Process`, ou `-SubscriptionId[0]` si fourni). La session Azure reste active dans le shell à la fin du script. Utilisez `-UseDeviceAuthentication` pour forcer une connexion par Device Code.

## Modèle CMDB synchronisé

### Classes de CIs & clés d'unicité

| Source | Objet | Classe ServiceNow | `name` | `correlation_id` |
|---|---|---|---|---|
| F5 LTM | Virtual Server (hors `ipForward`/`l2Forward`) | `cmdb_ci_lb_service` | `<nom>` (`Common`) ou `<part>/<nom>` | `f5:<fqdn>:vs:<fullPath>` |
| F5 LTM | Pool (tous, y compris orphelins) | `cmdb_ci_lb_pool` | `<nom>` (`Common`) ou `<part>/<nom>` | `f5:<fqdn>:pool:<fullPath>` |
| Azure LB L4 | `loadBalancingRules` (incl. HA Ports, hors NAT/Outbound) | `cmdb_ci_lb_service` | `<lbName>/<ruleName>` | `azure:<lbId>:rule:<rule>` |
| Azure LB L4 | `backendAddressPools` (y compris orphelins) | `cmdb_ci_lb_pool` | `<lbName>/<poolName>` | `azure:<lbId>:pool:<pool>` |
| Azure AppGw L7 | `requestRoutingRules` (`Basic`/`PathBasedRouting`, hors redirections) | `cmdb_ci_lb_service` | `<appGwName>/<ruleName>` | `azure:<agwId>:rule:<rule>` |
| Azure AppGw L7 | `backendAddressPools` (y compris orphelins) | `cmdb_ci_lb_pool` | `<appGwName>/<poolName>` | `azure:<agwId>:pool:<pool>` |

- **`load_balancer` (lookup parent)** :
  - F5 : `cmdb_ci_netgear` → `cmdb_ci_cmp_resource` → `cmdb_ci_server` (arrêt si introuvable).
  - Azure : recherche par `name` dans `cmdb_ci_cmp_resource` → `cmdb_ci_cloud_load_balancer` (si introuvable ou ambigu : warning + skip de ce LB sans retrait de ses CIs).
- **`input_url`** :
  - F5 : `https://` si profil Client SSL, `http://` si profil HTTP sans Client SSL, sinon `<ipProtocol>://` (ports `:443`/`:80` omis, `[ipv6]` entre crochets).
  - Azure AppGw : `https://` ou `http://` avec le 1er `hostName` non-wildcard si multi-site, sinon IP frontend résolue.
  - Azure LB L4 : `<protocol>://<frontendIp>[:port]` (`all://<ip>` pour les règles HA Ports).
- **`load_balancing_method` (`cmdb_ci_lb_pool`)** :
  - F5 : colonne auto-détectée (`load_balancing_method` / `load_balance_method`), mappage des 19 algorithmes F5 via `sys_choice` (fallback direct sur la valeur F5/OOB avec tirets, ex. `dynamic-ratio-member`).
  - Azure AppGw : `round-robin` (via `sys_choice` / fallback OOB).
  - Azure LB L4 : laissé vide (`loadDistribution` tracé dans `short_description`).
- **Adoption** : si un CI préexistant sans `correlation_id` correspond de façon unique (même `name` ou nom court sur le même `load_balancer`), il est adopté automatiquement pour éviter les doublons.
- **LB Pools sans parent actif ni enfant CMDB** : tout `cmdb_ci_lb_pool` doit posséder **à la fois** au moins un `LB Service` parent actif **et** au moins un membre valide résolu en CMDB. Tout pool orphelin ou sans membre CMDB valide est ignoré (non créé en CMDB, ou passé en `Retired` s'il existait déjà dans le périmètre géré), avec un compteur console et un avertissement par pool ignoré.
- **LB Services sans pool valide (cascade)** : tout `cmdb_ci_lb_service` n'ayant aucun pool identifié à la source **ou** dont tous les pools ont été exclus faute de membre en CMDB (y compris en chaîne multi-sauts type App Gateway → Azure LB interne) est également ignoré (non créé, ou passé en `Retired` s'il existait déjà dans le périmètre géré), avec compteur console et avertissement.
- **Détail des mises à jour** : dans les rapports (`HTML`/`CSV`/`JSON`), les prompts de confirmation et les résumés console, chaque `Update`, `AdoptUpdate` et `Retire` affiche les champs modifiés sous la forme `champ : 'ancienne valeur' -> 'nouvelle valeur'` (avec `(vide)` si la valeur est vide).
- **`discovery_source` (opt-in)** : omis par défaut afin d'éviter les boucles de mise à jour lorsque les ACL d'écriture ou la table `sys_choice` de ServiceNow bloquent ce champ. Passez `-DiscoverySource '<valeur>'` pour l'écrire explicitement. Une vérification post-écriture signale par avertissement tout champ envoyé que ServiceNow n'a pas enregistré.

### Relations (`cmdb_rel_ci`)

| Parent | Type | Enfant | Géré par les scripts |
|---|---|---|---|
| `Business service` | `Depends on::Used by` | `LB service` | **Non — jamais modifié ni supprimé** |
| `LB service` | *(champ `load_balancer`)* | Appliance F5 / Azure LB | Aucune relation `cmdb_rel_ci` créée |
| `LB service` | `Depends on::Used by` | `LB pool` | Oui (création + suppression obsolètes) |
| `LB pool` | `Depends on::Used by` | `Server` / `Cloud resource` / `LB service` | Oui (création + suppression obsolètes) |

Les membres de pools sont résolus dans l'ordre :
1. IP directe (`cmdb_ci_server` / `cmdb_ci_cmp_resource`) ou IP secondaire (`cmdb_ci_ip_address`),
2. `cmdb_ci_lb_service` par IP + port cible (désambiguïsation automatique si plusieurs VIP/règles partagent la même IP sur des ports distincts ; fallback sur port vide/wildcard type `all://`),
3. nom / FQDN du node (`cmdb_ci_server` / `cmdb_ci_cmp_resource` ; la convention F5 `h<hostname>_<ip>` est automatiquement normalisée en `<hostname>`, avec récupération de `<ip>` si `address` vaut `any6`),
4. `cmdb_ci_lb_service` par `name` exact ou host exact d'`input_url` (+ désambiguïsation port).

Les `cmdb_ci_lb_service` créés ou dont l'endpoint (`ip_address`/`port`/`input_url`) est mis à jour dans la même exécution sont également résolus automatiquement (ex. App Gateway → Azure LB interne). Les boucles circulaires à 2 sauts (`LB service -> LB pool -> même LB service`) sont bloquées avec un avertissement. Tout membre introuvable ou ambigu est ignoré avec un avertissement.

### Mapping des statuts (`operational_status` uniquement)

| Source / État | `operational_status` |
|---|---|
| F5 `enabled` (même si `offline` healthcheck) / AppGw `Running` / Azure LB `Succeeded` | `1` (Operational) |
| F5 `disabled` / AppGw `Stopped`/`Stopping`/`Failed` / Azure LB `Failed` | `2` (Non-Operational) |
| Disparu de la source (dans le périmètre filtré) | `6` (Retired) |

## Utilisation

### F5 BIG-IP LTM (`Sync-F5ToServiceNow.ps1`)
```powershell
# Simulation complète (-WhatIf) avec rapport HTML
.\Sync-F5ToServiceNow.ps1 `
    -F5Fqdn 'f5-prod.example.com' `
    -SnowInstance 'mycompany' `
    -SnowClientId '<client-id>' `
    -SkipCertificateCheck `
    -ReportPath '.\output\f5-report.html' `
    -WhatIf

# Exécution réelle filtrée sur des partitions (confirmation Oui / Oui pour tout / Non / Non pour tout)
$cred = Get-Credential
.\Sync-F5ToServiceNow.ps1 `
    -F5Fqdn 'f5-prod.example.com' `
    -F5Credential $cred `
    -SnowInstance 'mycompany' `
    -SnowClientId '<client-id>' `
    -Partition 'Common','Prod' `
    -ReportPath '.\output\f5-prod.json'
```

### Azure Load Balancer & Application Gateway (`Sync-AzureLbToServiceNow.ps1`)
```powershell
# Simulation sur toutes les souscriptions accessibles avec rapport HTML
.\Sync-AzureLbToServiceNow.ps1 `
    -SnowInstance 'mycompany' `
    -SnowClientId '<client-id>' `
    -ReportPath '.\output\azure-report.html' `
    -WhatIf

# Exécution ciblée sur une souscription, Application Gateways uniquement (option Device Code)
.\Sync-AzureLbToServiceNow.ps1 `
    -SnowInstance 'mycompany' `
    -SnowClientId '<client-id>' `
    -SubscriptionId '<subscription-id>' `
    -ResourceType 'ApplicationGateway' `
    -UseDeviceAuthentication `
    -ReportPath '.\output\azure-agw.csv'
```

## Tests unitaires

```powershell
pwsh -NonInteractive -NoProfile -File .\tests\Test-SyncF5ToServiceNow.ps1
pwsh -NonInteractive -NoProfile -File .\tests\Test-SyncAzureLbToServiceNow.ps1
```
