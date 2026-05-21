# Setup

This guide is the operational runbook for standing up the lab from scratch. It assumes you already have an isolated Microsoft 365 E5 tenant that you can use for testing.

## Prerequisites

- PowerShell 7
- Az module
- Microsoft.Graph module
- A Microsoft 365 E5 tenant isolated from production
- Permission to configure Sentinel, diagnostic settings, and the relevant Microsoft 365 connectors

## Order of operations

### 1. Provision the tenant

Start with the tenant itself. Create or confirm the Microsoft 365 E5 environment, assign the admin roles you need, and decide which users are simulation-only.

### 2. Disable security defaults for the simulation users

Some of the simulation flows in this lab need authentication patterns that security defaults would block. Disable them only for the lab users that need the behavior, and keep the tenant isolated.

### 3. Provision the synthetic users

Run the user-seeding script after you authenticate to Microsoft Graph.

```powershell
.\scripts\01_provision_users.ps1
```

### 4. Bootstrap Sentinel

Create or verify the Log Analytics workspace, Sentinel onboarding, and the connectors that bring Microsoft 365 telemetry into the workspace.

```powershell
.\scripts\04_sentinel_bootstrap.ps1
```

### 5. Verify connectors

Check that the expected activity lands in Sentinel and Defender before you run the simulation scripts. The exact tables depend on which connectors you enabled, but at minimum you should expect identity and office activity data to show up.

### 6. Run the simulation scripts

Run the scenario scripts one at a time first, then use the attack-day runner once you are comfortable with the output.

```powershell
.\scripts\02_signin_simulation_v2.ps1
.\scripts\03_mail_simulation_v2_fixed.ps1
.\scripts\05_spo_teams_activity.ps1
.\scripts\06_defender_default_telemetry.ps1
.\scripts\07_identity_audit_telemetry.ps1
.\scripts\08_exchange_post_compromise_telemetry.ps1
.\scripts\09_spo_exfil_telemetry.ps1
.\scripts\10_attack_day_runner.ps1
```

## Ingestion sanity check

Use a broad KQL query to confirm that telemetry reaches the workspace. This query is noisy on purpose; it is a quick ingestion check, not a detection.

```kusto
union withsource=Table *
| take 20
```

If that query returns rows from the tables you expect, the ingest path is alive. If it does not, check connector configuration, workspace permissions, and the time delay between the simulation and ingestion.

## After the first pass

Once the basics work, tighten the environment in this order:

1. Confirm the user set in `data/synthetic_users.csv`
2. Run the identity simulations
3. Run the mailbox simulations
4. Run the SharePoint and OneDrive simulations
5. Validate the detections in `detections/`
6. Write notes in `investigations/`

