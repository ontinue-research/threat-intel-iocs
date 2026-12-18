# Indicators of Compromise (IOCs) - SilentHandoff

**Publication Date:** 18 December 2026  
**Classification:** TLP:CLEAR  
**Author:** Ontinue's Advanced Threat Operations Team

## Assessment Key

Indicators are labelled by evidence type: **Observed** (present in Ontinue log data), **Reported** (victim-reported and not independently verified) or **Suspected** (analytical assessment). Confidence levels are Ontinue's assessment of the indicator's relevance to this activity.

## Overview

SilentHandoff is Ontinue's tracking designation for an observed attack pattern involving Microsoft Teams vishing, IT support impersonation, Microsoft Quick Assist and the suspected disclosure of authentication material through browser developer tools.

Subsequent investigations identified anomalous Microsoft Graph requests and bulk SharePoint downloads associated with matching authentication token and session identifiers.

The exact authentication material disclosed and its subsequent reuse remain unconfirmed.

## Indicators of Compromise

### IP Addresses

| Indicator | Description | First seen (UTC) | Last seen (UTC) | Confidence |
| --- | --- | --- | --- | --- |
| `45.227.253[.]44` | Source address of the bulk SharePoint download activity. Geolocated to Panama. | 2026-12-15 14:59:52 | 2026-12-15 16:28:11 | High |

Confidence reflects that the address was observed in the incident logs. It does not establish actor identity. IP geolocation is approximate and addresses can be shared or change hands, so treat this as a time-bound hunting indicator.

### User Agents

| Indicator | Description |
| --- | --- |
| `PlainDocxPanel/2.0` | Unusual user agent observed during bulk SharePoint download activity. Easily changed by an attacker, so do not rely on it alone. |

### Domains

| Indicator | Description |
| --- | --- |
| `1ty[.]me` | Legitimate one-time message-sharing service. The victim reported pasting copied information here. Ontinue has not verified what was submitted. Contextual indicator only. |

### Application Identifiers

| Application Name | Application ID |
| --- | --- |
| M365ChatClient | `c0ab8ce9-e9a0-42e7-b064-33d422df41f1` |

The application identifier was observed in the SharePoint audit context. **Its presence alone does not indicate compromise.**

## Behavioural Indicators

- Unsolicited external Microsoft Teams contact impersonating IT support.
- Microsoft Quick Assist activity following unexpected support contact.
- Victim-directed interaction with Microsoft 365 Copilot and browser developer tools.
- Browser connections to one-time message-sharing services.
- High-volume Microsoft Graph file-content requests.
- Bulk SharePoint downloads using an unusual user agent.
- Matching authentication identifiers across Microsoft Graph, SharePoint and Entra ID.
- Anomalous resource access without a corresponding suspicious new sign-in.

## Observed Microsoft Graph Request Pattern

```text
GET /v1.0/drives/{drive-id}/items/{item-id}/content
```

This is a legitimate Microsoft Graph endpoint. Investigate anomalous request volumes, source addresses, user agents and authentication context.

## MITRE ATT&CK

| Technique ID | Technique | Assessment |
| --- | --- | --- |
| T1566.004 | Phishing: Spearphishing Voice | Reported |
| T1219.002 | Remote Access Tools: Remote Desktop Software | Reported (Quick Assist) |
| T1528 | Steal Application Access Token | Suspected |
| T1550.001 | Use Alternate Authentication Material: Application Access Token | Suspected |
| T1213.002 | Data from Information Repositories: SharePoint | Observed (file download activity) |

## Detection Guidance

Use these indicators with authentication, endpoint and cloud resource telemetry.

Microsoft Teams, Quick Assist, Microsoft 365 Copilot and 1ty[.]me are legitimate services. Their use alone should not be considered malicious.

Matching token and session identifiers establish authentication context but do not independently establish token theft or replay.

## References

- Ontinue ATO - From Copilot to SharePoint: Investigating Token Abuse Following Teams Vishing
