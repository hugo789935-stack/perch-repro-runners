# perch-repro-runners

Automated bug reproduction for the [Perch AI](https://www.perchai.app) community Discord.

When someone reports a bug on Windows or macOS in the Perch AI help forum, PerchBot (the
community's support bot) starts the `repro` workflow here. It runs on GitHub's own Windows and
macOS machines and tries the real products from empty folders:

- **Perch CLI**: a clean `npm install` of the reported version, `perch --help`, `perch status`
  and, when the report is about editor integrations, the ACP handshake (`perch acp`).
- **Perch Terminal**: downloads the official installer, installs it silently, opens it and takes
  screenshots. An AI tester can then use the app step by step (the bot sends each step), signed out
  or signed in with Perch AI's test account.

## Privacy

- The workflow gets versions and switches only, never the text of anyone's report.
- Results and screenshots are encrypted for the bot (`bot-public.pem`) before they are uploaded,
  and the uploads are deleted after a day. The workflow logs only name the steps.
- No member's account or key is ever used. A signed-in check uses Perch AI's own test account: the bot
  sends a short-lived sign-in (it ends within the hour and can't be renewed) encrypted with a key only
  that one machine holds; it is never logged, and the machine is discarded after the run. Signed in,
  the tester never opens billing, key, account or sign-out pages.

Not affiliated with or endorsed by Perch AI.
