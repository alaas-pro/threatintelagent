# AlayaCare Threat Intelligence Agent

A purpose-built threat-intel agent that monitors security threats relevant to
AlayaCare's specific context — B2B SaaS, AWS-hosted, healthcare/PHI data,
SOC 2 / HITRUST compliance — and produces a daily analyst briefing.

**Built as part of an internship application for the Security Analyst Intern role.**

## What it does

1. **Collects** raw threat data from four sources:
   - **CISA KEV** — vulnerabilities being actively exploited in the wild
   - **NVD** — recent high-severity CVEs (last 7 days)
   - **HIPAA Journal RSS** — healthcare sector breach news
   - **DNS** — checks whether known lookalike/typosquat domains are registered
2. **Pre-filters** with deterministic keyword rules to drop obvious noise
   (cheap rules first, expensive reasoning second — the standard SOC pattern).
3. **Reasons** about each surviving finding using Claude to score
   AlayaCare-specific relevance (0–100), assign severity, and write a
   one-paragraph analyst note plus recommended action.
4. **Emits** results to `findings.json`, which the dashboard renders.

## Architecture

```
┌────────────────────┐
│ CISA KEV   ─┐      │
│ NVD CVEs   ─┤      │       ┌─────────────┐       ┌───────────────┐
│ Healthcare ─┼──────┼──────▶│ Pre-filter  ├──────▶│ Claude scoring│
│ Typosquats ─┘      │       │ (keywords)  │       │ + analyst note│
└────────────────────┘       └─────────────┘       └───────┬───────┘
                                                            │
                                       ┌────────────────────▼──────────┐
                                       │ findings.json → dashboard.html│
                                       └───────────────────────────────┘
```

## Why I built it this way

The JD calls out three things that this project hits directly:

| Job requirement                                                | How this project addresses it                                     |
| -------------------------------------------------------------- | ----------------------------------------------------------------- |
| *"Research new security threats... relevant to modern SaaS"*   | Multi-source collector tuned to SaaS/healthcare/AWS               |
| *"Curious about how AI can improve security operations"*       | LLM reasoning layer for relevance triage, not just keyword search |
| *"Build dashboards or reports that track security metrics"*    | Severity-grouped HTML briefing with filters                       |
| *"Assist with phishing simulations"*                           | DNS-based typosquat detection feeds the same pipeline             |

The two-layer design (cheap rules → expensive LLM) is intentional. If you LLM-score every CVE
on NVD, you waste tokens. If you only keyword-filter, you miss novel threats that don't match
your wordlist. Pre-filter on the obvious stuff, then reason about what's left.

## Run it

```bash
pip install anthropic
export ANTHROPIC_API_KEY=sk-ant-...
python agent.py
open dashboard.html       # or just double-click it
```

If `ANTHROPIC_API_KEY` is unset, the agent falls back to deterministic
keyword scoring so the demo still runs.

## Files

- `agent.py` — collector + reasoning pipeline (~300 lines, stdlib + `anthropic`)
- `dashboard.html` — self-contained UI (no build step, no framework)
- `findings.json` — output of the last run; pre-populated with sample data
  so the dashboard works before the agent has been run

## What I'd build next

If I had another evening:

- **MITRE ATT&CK mapping** — tag findings with relevant techniques
- **Slack/Teams webhook** — push CRITICAL/HIGH findings to the security channel
- **Diff mode** — only surface findings new since the last run
- **AWS Config integration** — pull real misconfig findings from a target account
- **crt.sh** — watch certificate transparency logs for newly-issued certs on
  lookalike domains (catches typosquats earlier than DNS does)

## What this project is NOT

- It's not production-ready. There's no auth, no rate limiting, no retries,
  no persistent state. It's a demo of the *approach*.
- The lookalike domain list is hardcoded; a real version would generate
  permutations and check certificate transparency logs continuously.
- LLM-based scoring is helpful for triage but should never be the only
  input to a remediation decision.
