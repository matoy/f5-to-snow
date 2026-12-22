# Sync-F5ToServiceNow

Script PowerShell 7+ permettant de synchroniser les **LB Services** (Virtual Servers), **LB Pools** et leurs **relations CMDB** depuis un load balancer **F5 BIG-IP LTM** vers **ServiceNow** (Table API + OAuth2 PKCE).

## Prérequis

- **PowerShell 7+** (`pwsh`)
- Accès réseau HTTPS vers :
  - le F5 BIG-IP LTM (`https://<F5Fqdn>/mgmt/...`)
  - l'instance ServiceNow (`https://<instance>.service-now.com`)
- **Application OAuth2 ServiceNow** configurée en **Public Client** avec :
  - Flux : **Authorization Code + PKCE** (`S256`)
  - Redirect URI : `http://localhost:8400/callback` (ou une autre URL passée via `-RedirectUri`)
- **Droits ServiceNow** pour l'utilisateur authentifié :
  - Lecture / Création / Mise à jour : `cmdb_ci_lb_service`, `cmdb_ci_lb_pool`
  - Lecture / Création / Suppression : `cmdb_rel_ci`
  - Lecture : `cmdb_rel_type`, `cmdb_ci_netgear`, `cmdb_ci_cmp_resource`, `cmdb_ci_server`, `cmdb_ci_ip_address` (et `sys_choice` en option pour résoudre les choix de `Load balancing method`)

> **Note Windows** : `HttpListener` sur `http://localhost:<port>/callback/` fonctionne généralement sans droits administrateur. Si une erreur ACL survient, exécutez une fois en administrateur :
> ```powershell
> netsh http add urlacl url=http://localhost:8400/callback/ user="$env:USERDOMAIN\$env:USERNAME"
> ```

## Modèle CMDB synchronisé

### Classes de CIs

| Objet F5 | Classe ServiceNow | Clé d'unicité (`correlation_id`) |
|---|---|---|
| Virtual Server (hors `ipForward`/`l2Forward`) | `cmdb_ci_lb_service` | `f5:<fqdn>:vs:<fullPath>` |
| Pool (tous, y compris orphelins) | `cmdb_ci_lb_pool` | `f5:<fqdn>:pool:<fullPath>` |

- Le champ `name` vaut `<nom>` pour la partition `/Common` et `<partition>/<nom>` pour les autres partitions.
- Le champ `load_balancer` référence le CI de l'appliance F5 (recherché dans l'ordre : `cmdb_ci_netgear` → `cmdb_ci_cmp_resource` → `cmdb_ci_server`).
- Sur `cmdb_ci_lb_service`, `ip_address`, `port` et `input_url` sont renseignés (`https://` si profil Client SSL, `http://` si profil HTTP sans Client SSL, sinon `<ipProtocol>://`, crochets `[ipv6]` pour IPv6, et omission des ports par défaut `:443`/`:80`).
- Le champ standard **Load balancing method** (`load_balance_method` ou `load_balancing_method`) sur `cmdb_ci_lb_pool` est rempli à partir des choix actifs dans `sys_choice` (avec fallback sur les libellés standards OOB si `sys_choice` est vide ou inaccessible).
- Le champ `discovery_source` est positionné à `F5-LTM-Sync` (personnalisable via `-DiscoverySource`).
- Si un CI préexistant du même `name` existe sans `correlation_id` et sans conflit, il est **adopté** automatiquement (évite les doublons).

### Relations (`cmdb_rel_ci`)

| Parent | Type | Enfant | Géré par le script |
|---|---|---|---|
| `Business service` | `Depends on::Used by` | `LB service` | **Non — jamais modifié ni supprimé** |
| `LB service` | *(champ `load_balancer`)* | Appliance F5 | Aucune relation `cmdb_rel_ci` créée (lien porté par le champ `load_balancer`) |
| `LB service` | `Depends on::Used by` | `LB pool` | Oui (création + suppression obsolètes) |
| `LB pool` | `Depends on::Used by` | `Server` / `Cloud resource` | Oui (création + suppression obsolètes) |

La détection des pools rattachés à un Virtual Server couvre :
1. la propriété `pool` par défaut du VS,
2. les **LTM Policies** publiées attachées au VS,
3. les **iRules** attachées au VS (les références statiques sont extraites ; les références dynamiques comme `pool $var` génèrent un warning).

Les membres de pools sont résolus dans l'ordre : IP directe (`cmdb_ci_server` / `cmdb_ci_cmp_resource`) → IP secondaire (`cmdb_ci_ip_address`) → nom/FQDN du node (la convention F5 `h<hostname>_<ip>` est automatiquement normalisée en `<hostname>`, avec récupération de `<ip>` si `address` vaut `any6`). Tout membre introuvable ou ambigu est ignoré avec un avertissement.

### Mapping des statuts

Seul le champ `operational_status` est utilisé (aucun filtre ni écriture sur `install_status`).

| État F5 | `operational_status` | Détail |
|---|---|---|
| Présent & `enabled` (même si `offline` healthcheck) | `1` (Operational) | `availability`/`enabled`/`reason` tracés dans `short_description` |
| Présent & `disabled` (ou `disabled-by-parent`) | `2` (Non-Operational) | Idem |
| Disparu du F5 | `6` (Retired) | Non destructif (limité aux partitions filtrées si `-Partition` est actif) |

## Paramètres

| Paramètre | Obligatoire | Défaut | Description |
|---|---|---|---|
| `-F5Fqdn` | Oui | — | FQDN du F5 BIG-IP LTM |
| `-F5Credential` | Non | Invite `Get-Credential` | Identifiants F5 (`PSCredential`) |
| `-SnowInstance` | Oui | — | Nom court (`mycompany`), FQDN ou URL ServiceNow |
| `-SnowClientId` | Oui | — | Client ID OAuth2 (PKCE) ServiceNow |
| `-RedirectUri` | Non | `http://localhost:8400/callback` | URI de redirection OAuth2 |
| `-Partition` | Non | Toutes | Filtre sur une ou plusieurs partitions F5 |
| `-F5HostCiName` | Non | `-F5Fqdn` / nom court | Surcharge pour résoudre le CI de l'appliance F5 |
| `-F5LoginProvider` | Non | `tmos` | Provider d'authentification F5 |
| `-DiscoverySource` | Non | `F5-LTM-Sync` | Valeur de `discovery_source` |
| `-SkipCertificateCheck` | Non | `$false` | Ignore les erreurs TLS du certificat F5 |
| `-ReportPath` | Non | — | Exporte le bilan en HTML (`.html`/`.htm`), CSV (`.csv`) ou JSON (`.json`), même avec `-WhatIf` |
| `-Force` | Non | `$false` | Désactive la confirmation interactive (ignoré si `-WhatIf`) |
| `-WhatIf` / `-Confirm` | Non | `ConfirmImpact = High` | Simulation sans écriture / contrôle des confirmations |

## Exemples d'utilisation

### 1. Simulation complète (`-WhatIf`)
```powershell
.\Sync-F5ToServiceNow.ps1 `
    -F5Fqdn 'f5-prod.example.com' `
    -SnowInstance 'mycompany' `
    -SnowClientId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
    -SkipCertificateCheck `
    -WhatIf
```

### 2. Exécution réelle avec confirmation interactive (`Oui / Oui pour tout / Non / Non pour tout`)
```powershell
$cred = Get-Credential
.\Sync-F5ToServiceNow.ps1 `
    -F5Fqdn 'f5-prod.example.com' `
    -F5Credential $cred `
    -SnowInstance 'mycompany' `
    -SnowClientId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
    -SkipCertificateCheck `
    -ReportPath '.\reports\f5-prod-sync.json'
```

### 3. Synchronisation ciblée sur une ou plusieurs partitions
```powershell
.\Sync-F5ToServiceNow.ps1 `
    -F5Fqdn 'f5-prod.example.com' `
    -SnowInstance 'mycompany' `
    -SnowClientId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
    -Partition 'Common','Prod' `
    -ReportPath '.\reports\f5-prod-partitions.csv'
```

## Exécution des tests unitaires

```powershell
pwsh -NoProfile -File .\tests\Test-SyncF5ToServiceNow.ps1
```
