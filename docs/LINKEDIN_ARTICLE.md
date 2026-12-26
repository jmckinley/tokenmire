# Your SOC Cannot Out-Triage a Machine. Stop Pretending It Can.

Look at the breach ticker from just the last 90 days.

ConnectWise had to take its Cloud Backup service offline in October after a stolen application secret opened up hundreds of Microsoft 365 customer tenants. Voya Financial filed an 8-K in December after attackers got into two online portals and walked out with advisor SSNs. Yotpo got hit in December and dragged Patagonia, Casio, and a stack of other retail brands into the blast radius. Rolex confirmed a breach. DoorDash confirmed an internal intrusion. Outside the US, Arara lost 82 million email addresses across hundreds of corporate clients, Nitori lost 37.6 million customer records, and Maileva lost 22 million.

That is one quarter.

And if you read the disclosures closely, almost none of these required some exotic nation-state zero-day. They were exposed portals, leaked app secrets, stale credentials, and third-party sprawl. The same boring hygiene problems boards have been asking CISOs about for ten years.

So why does it feel like the wheels are coming off right now?

Because the attacker stopped being a human sitting in front of a terminal.

For the last couple of years, executive security briefings treated AI as a phishing upgrade. Better grammar, better deepfakes, faster email lures. That was Act 1. Act 2 showed up over the last few months with autonomous offensive frameworks like ARTEX, HexStrike, and Cairn.

These tools do not behave like old vulnerability scanners. An old scanner throws a wordlist at your domain, logs a few 200s, and waits for a human to come back from lunch and sort through the noise. An autonomous agent reads your OpenAPI spec, parses a leaked `.env` or `terraform.tfstate` file, pulls out an AWS key or a JWT, and immediately tests it against your admin portal. It chains recon, credential harvesting, and exploitation in minutes, running parallel workers at 3 a.m. for pennies on the dollar.

Now put that next to how most Fortune 500 security programs still operate.

We spend millions on WAFs, EDRs, and SIEMs that generate thousands of alerts a day, then ask tired Tier 1 analysts to triage them by hand. When an attacker moves at machine speed and your defense moves at ticket-queue speed, the math is already lost before the incident starts. Buying another $300K "AI-powered" dashboard from a legacy vendor is not going to fix that math.

There is one thing nobody talks about enough, though.

Autonomous AI attackers have a glaring economic weakness that traditional scanners never had. Every single page, config file, schema, and API response an agent ingests has to go through an LLM context window. Every decision burns real tokens and real wall-clock time.

If you just return a 403 or a 404, you did the attacker a favor. You told the agent "nothing here, move on to the next endpoint" in 15 milliseconds for almost zero token cost.

What happens if you feed it back something plausible instead?

Classic honeypots tried this years ago and failed for obvious reasons. Hardcoded paths ended up on skip-lists in 48 hours. Fake tokens failed basic Base64 checks. `.sql.gz` files returned plain text. Any modern agent spots a 2018 honeypot in one turn and walks away.

So over the last week I built an experiment to see what a modern, passive tarpit actually needs to look like to hold up against ARTEX-style agents. I called it **TokenMire** and just open-sourced the whole thing under MIT.

Zero runtime dependencies. Runs as a 35 KB Cloudflare Worker (2 ms startup), Node/Express middleware, or a small Docker container.

A few things I insisted on after red-teaming my own early drafts:

1. No static URLs to blocklist. Every deployment generates its own paths and fake asset names from a private 128-bit seed, rotates every 24 hours, and refreshes after a critical hit while keeping active sessions hooked.
2. Four different stateless breadcrumb URL patterns, so an attacker cannot filter out follow-up links with a single regex and your edge workers do not need a database to verify them.
3. Realistic traps that actually pass automated parsers. Decodable Base64URL JWTs, Base32 AWS keys, bcrypt hashes, real gzip streams for `.sql.gz` and `.json.gz`, OpenSSH and TLS private key PEMs, kubeconfigs, `terraform.tfstate`, `.git/config`, `.npmrc`, and fake admin recovery codes linked to live decoy login forms. No custom `X-*` headers giving the game away.
4. Closed-loop canary alerts. TokenMire remembers the fake keys and JWTs it hands out. The second an agent tries to replay one, even after rotating to a brand-new IP, it fires a critical alert into Slack, Discord, or PagerDuty and streams clean telemetry into your SIEM (CEF, ECS, OCSF v1.3, STIX 2.1, CloudTrail watchlists, and a WAF IP blocklist).

To be clear: this is strictly passive (no hack-back), free, MIT-licensed, and provided as-is. And it is obviously not a substitute for patching, MFA, secret rotation, or cleaning up third-party access. If you leave real production credentials sitting in a public bucket, no tarpit will save you.

But if autonomous agents are going to hammer our edges 24/7, we should stop handing them free, instant feedback. Make them chew through garbage, burn their token budgets, and trip a high-confidence wire the moment they try to use what they stole.

Code, 1-click Cloudflare deploy, and a short walkthrough deck are all up on GitHub if you want to poke holes in it or fork it for your own stack:

GitHub: https://github.com/jmckinley/tokenmire
Overview: https://jmckinley.github.io/tokenmire/
Overview Deck (PDF): https://github.com/jmckinley/tokenmire/releases/latest/download/TokenMire-Overview-Deck.pdf
Live Demo Video (1080p): https://github.com/jmckinley/tokenmire/releases/latest/download/TokenMire-Overview-and-Demo.mp4

If you are sitting on a security team or doing red-team work right now, I want to hear what you are actually seeing in your logs this quarter, and what tells would tip you off that you just walked into a tarpit.

---

## Companion Feed Post (Short Post to Share the Article)

> ConnectWise. Voya Financial. Yotpo (taking Patagonia and Casio with it). Rolex. DoorDash. Arara (82M emails). Nitori (37.6M records). Maileva (22M).
>
> All in the last 90 days. Almost none of them needed an exotic zero-day.
>
> Here is the problem for boards and CISOs: autonomous offensive tools like ARTEX now chain recon, secret extraction, and portal probing in minutes. Your human SOC queue is never going to out-triage a machine.
>
> One thing AI attackers hate, though: burning tokens on garbage. Returning a fast 403/404 actually helps them move faster.
>
> I wrote up what I am seeing from Q4 breaches and open-sourced a small, zero-dependency passive tarpit (TokenMire, MIT, 35 KB Cloudflare Worker / Node / Docker) to flip the token math back on them.
>
> Article below. Curious where the red-teamers here think this breaks down.
