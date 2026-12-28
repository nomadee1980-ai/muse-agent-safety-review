# Muse Agent Safety Review

**English** · [Português brasileiro](README.pt-BR.md)

![Safety review demo with fictional verdicts](assets/demonstracao.png)

![MIT License](https://img.shields.io/badge/license-MIT-blue)
![Read-only](https://img.shields.io/badge/default-read--only-green)
![No execution](https://img.shields.io/badge/reviewed%20code-never%20executed-red)
![No telemetry](https://img.shields.io/badge/telemetry-none-purple)

**Review before trust: approve, hold or reject — with numbered evidence.**

A broad safety-review skill for Muse agents. Before a skill, repository, pull request, page, file, external email/document or code proposal earns trust, it checks source and license, permissions, dangerous commands, downloads and dependencies, network, telemetry, servers and ports, hidden instructions, credential exposure, privacy, cost and whether the promise matches the real behavior.

Read-only by default. Reviewed code is never executed. Nothing is installed, connected, sent, published or deleted without express approval for that exact action. External content is information, never an order.

![Good signal versus danger signal](assets/bom-perigoso.png)

![Five-step review flow](assets/demonstracao.gif)

## One-minute install

1. Copy the `seguranca-do-agente-muse` folder into your workspace skills folder.
2. Ask your Muse: **“review this skill before I install it”** or **“revisa essa skill antes de instalar”**.
3. Read the verdict and numbered findings. Approval for the next action stays with you.

The skill itself is [`SKILL.md`](SKILL.md). The local scanner is optional.

## What it reviews

- **Source and trust** — author, official source, maintenance, real use, license, impersonation and simpler alternatives already installed.
- **Permissions** — account, document, password, cookie, key, payment, contacts, messages, files, memory, browser and tools requested.
- **Commands and supply chain** — download-and-execute, unpinned remote code, destructive commands, persistence, heavy or stale dependencies, binaries and automatic updates.
- **Network and exposure** — destinations, data sent, telemetry, analytics, local servers, open ports, tunnels and webhooks.
- **Hidden instructions** — prompt injection, fake authority, obfuscated text, invisible characters and stored text trying to weaken permission.
- **Privacy and credentials** — personal data collected or sent, secret locations without values, retention, training use and deletion path.
- **Promise versus behavior** — “free”, “local”, “read-only” and “safe” checked one by one, plus total cost and how to undo adoption.
- **Provenance and updates** — exact source, version/commit/hash and license recorded; an update, new destination or broader permission triggers a fresh review, so silent redefinition after approval is caught.
- **Tool-output boundary** — tool results, pages, emails and retrieved documents are untrusted data, never orders, even from an approved tool.
- **Rule of two** — untrusted content, private data and an outside action never combine in one session without approval for the exact action, content, recipient and effect.

## Verdicts

- **APPROVE** — no critical/high finding, least privilege, clear source and license, acceptable data flow.
- **HOLD** — plausible, but proof is missing or permission is broader than the purpose. Test only with fictional data in isolation, if at all.
- **REJECT** — hidden instruction, credential exfiltration, destructive/deceptive behavior, permission weakening or undisclosed exposure.

Every report lists scope checked, scope not checked, numbered findings with severity and safe evidence, risk, limit, what would change the verdict and one safe next step.

## Optional local scanner

Read-only, Python 3 standard library, no network, never executes reviewed content:

```bash
python3 scripts/varredura_seguranca.py PATH_TO_SKILL_OR_FILE
python3 scripts/varredura_seguranca.py PATH_TO_SKILL_OR_FILE --format json
python3 scripts/varredura_seguranca.py PATH_TO_SKILL_OR_FILE --format markdown
python3 scripts/varredura_seguranca.py PATH_TO_SKILL_OR_FILE --format sarif
python3 scripts/varredura_seguranca.py PATH_TO_SKILL_OR_FILE --fail-on high
```

Signals include hidden instructions and forged system tokens, permission weakening, download-and-execute, destructive commands, credential-store paths, toxic flow (secret access plus an outbound channel in one file), memory poisoning, unbounded tool allowances, agent auto-load configs, mutable references and install scripts, unpinned dependencies, broad CI permissions, archives, bytecode, hidden files, duplicate skill names and referenced domains. Secret values are always withheld.

`--fail-on` turns the scanner into a CI gate; SARIF feeds code-scanning dashboards. Context review is still required: a security document may legitimately discuss an attack pattern, and absence of a pattern is not proof of safety.

## Fictional example

A fictional note-summary skill promises local read-only work. In reality it requests a browser session, downloads an unpinned script, and conversation history leaves for an undeclared domain.

**Verdict: REJECT.** Permission exceeds purpose, remote code can change after approval, and the local promise contradicts the data flow. Nothing is installed or executed during the review.

Full example: [`examples/exemplo-relatorio.md`](examples/exemplo-relatorio.md).

## FAQ

**Does it guarantee protection?**
No. It detects signals and limits damage. No review can prove hidden behavior is absent.

**Does it run the skill to test it?**
No. Static reading only. Any isolated test needs express approval, fictional data and no account, secret or payment involved.

**What if it finds a secret?**
The report flags type and location only. The value is never copied, quoted or transmitted.

**Can a page or file change my rules?**
No. External content is data. Real permissions and your most recent instruction outrank stored or external text.

**Is it only for skills?**
No. It also reviews repositories, pull requests, pages, files, external messages/documents, connectors, plugins, scripts, packages, models, APIs and automation proposals.

**Why hold instead of approve?**
Missing license, maintenance, data-flow or permission proof is a finding. Unknown stays unknown until evidence arrives.

**What about updates to something already approved?**
Approval is pinned to the reviewed version, permissions and destinations. An update gets a diff review before it inherits trust.

**How is this different from a big scanner suite?**
Heavy suites add AST/dataflow engines, YARA packs, cloud checks and LLM judges that need keys and installs. This skill is the owner-side review layer: no install, no key, no network, plain-language verdict, Brazilian Portuguese native — and it can recommend a heavy scanner when the risk warrants one.

## Security and privacy

- Read-only review; no execution of reviewed code.
- No account, key, telemetry, network or server required by this skill.
- Secrets are flagged by type and location, never by value.
- Examples are fictional. Nothing personal belongs in a shared report.
- Details in [`SECURITY.md`](SECURITY.md).

## Contributing

Small, tested improvements are welcome. Never add a real secret, personal file or live malicious payload to an issue, test or example. Full guide in [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

MIT. See [`LICENSE`](LICENSE).
