# Scam-Call Firewall

An inbound screening hotline built for the Twilio Voice AI Hackathon (Track 1):
a caller states who they are and why they are calling, explainable rules score
impersonation / urgency / code-asking / payment-rail / remote-access signals
(0–100), and the caller hears a HIGH / MEDIUM / LOW verdict plus callback
advice — hang up and call the organisation back on its official number.

## How it works

- `risk.mjs` — pure scoring core, 13 explainable rules. Every point of the
  score is traceable to a named signal; there is no black-box model.
  Legitimate security warnings ("we will never ask for your one-time code")
  are explicitly not counted as code-asking.
- `server.mjs` — dependency-free Twilio webhook (Node.js ≥ 18, no packages):
  - `POST /voice` — TwiML `<Gather>` collects the caller's spoken self-report
  - `POST /assess` — scores the transcript and speaks the verdict
  - `GET /health` — liveness check
  - Request bodies are capped at 64 KB; spoken text is XML-escaped.

## Run it

```bash
node server.mjs          # PORT env, default 8787
npm test                 # risk tests 14/14, server tests 4/4
node demo.mjs            # offline demo: scam script HIGH, library call LOW
node demo.mjs "<caller statement>"   # score any statement
```

Point a Twilio number's voice webhook at `POST /voice` on your deployment.

## Example

Caller: "This is your bank's fraud team. Read me the verification code we
just sent, urgently, and do not hang up."

Verdict: **95/100 HIGH** — bank impersonation + code-asking + stay-on-the-line signals,
with advice to hang up and call the bank on the number printed on the card.

## License

MIT — see `LICENSE`.
