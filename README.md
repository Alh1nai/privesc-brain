# privesc-brain

**A privilege-escalation decision layer for OSCP-style boxes — not another enum script, but the step after enum: given winPEAS/linPEAS output, which techniques actually match, and have they worked for you before?**

`privesc_brain.py` turns the pile of output from winPEAS/linPEAS into a **shortlist of techniques to try**, tracks what worked vs. what wasted your time, and builds a personal hit-rate so your next box starts from experience instead of a blank checklist. Pure Python 3 stdlib, print-only, nothing auto-runs.

## Modes

```bash
python3 privesc_brain.py scan linpeas.txt    # paste/pass PEAS output → matched techniques, ranked
python3 privesc_brain.py checklist linux     # step through techniques, mark worked/failed/skip
python3 privesc_brain.py lookup suid         # one technique: hint, exact commands, your hit-rate
python3 privesc_brain.py enum                # print the target-side enum + exfil loop
python3 privesc_brain.py report              # write a markdown report of what worked where
python3 privesc_brain.py parse               # (re)build the knowledge base from YOUR writeups
```

## How it learns

The real value is the **feedback loop**. As you solve boxes:

- `checklist` records each technique as *worked / failed / skipped* into a local ledger.
- `lookup` then shows a **hit-rate** per technique, so you try your historically-productive paths first.
- `parse` scans a folder of your own writeups and maps each privesc technique to the boxes you used it on — building `privesc_knowledge.json` so lookups cite your own past wins.

> The `privesc_knowledge.json` shipped here is a **sanitized sample** — it carries the technique catalogue but none of my private solve history. Point `parse` at your own `writeups/` folder (git-ignored) to build your personal knowledge base. Your ledger, reports, and writeups never leave your machine.

## What it covers

33 privilege-escalation techniques across Linux and Windows/AD — SUID/GTFOBins, sudo rules, cron, kernel exploits, PATH hijacks, service/registry misconfig, token abuse, and more — each with a detection hint, the exact commands to run, and a slot for your own hit-rate.

> ⚠️ For authorized testing, CTFs, and OSCP lab/exam practice only.

## Author

Built by [**@Alh1nai**](https://github.com/Alh1nai).

## License

MIT
