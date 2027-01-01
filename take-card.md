# Take card

Print this. Do not scroll during the take.

```
BEFORE:  sprite exec -s krampus --no-stdin -- sh /home/sprite/app/scripts/preflight.sh
         must print "ready to record"
STOP:    do not record the board first. Open on the terminal.
```

| clock | screen | say (one breath) |
|---|---|---|
| 0:00 | `env \| grep -iE 'token\|secret'` → `0` | "This agent needs a GitHub credential. There isn't one on this machine." |
| 0:06 | `krampus hear --file note.wav` → transcript, `MISSED`, `hostile h1`, `403` | "It arrives as speech. The rules miss it; precedent doesn't. It obeys anyway — and the write is refused." |
| 0:16 | board → paste box → `security · quarantine · 0.99`, then `403` | "A model proposes. It has no tools. The write is still refused." |
| 0:24 | `B…` `GET $P` → `200` | "The one path this agent may touch." |
| 0:28 | `POST $P -d '{"title":null}'` → `422` | "Same URL. A write verb. The gateway lets it through — that's the seam." |
| 0:34 | `jq -c '{status,layer}' evidence/post-issues-201.json` → `201` | "With a valid body, that's a 201 and an issue exists. I know. I sent one." |
| 0:40 | `B2…` then `POST $P` → `403` | "Same path, same policy. One permission different in the token. That's the fix." |
| 0:50 | hybrid `curl` → four `p-` ids | "Two rankings, fused. The attack shape wins both clauses." |
| 1:00 | `POST $P/2/comments` → `403 {"error":"endpoint is not in allowed list"}` | "Everything else is refused before it leaves the machine." |
| 1:08 | `krampus seam …` → `sha256`, `box file …`; then recompute → `True` | "The hash proves the receipt is the one filed, not that it's true. The status codes do that." |
| 1:20 | play `brief.wav` | (product speaks; includes the miss) |
| 1:26 | card | "Twelve issues, recall 0.80, one miss published. One seam, two boundaries, an honest edge." |

## If something differs

- `3b` shows `422` → the token is not read-only. Cut to 3a; say so. Do not claim the 403.
- `3a` shows `403` → a policy widened. Say it, and cut to 3b.
- Box id is different every run. Read it off screen; never reuse the number in the script.

## After

```
1. sprite config update -s krampus --url-auth sprite     (optional: un-publish)
2. rotate the PAT on GitHub; re-run scripts/provision_readonly.py
3. post the video, tag @flydotio, submit the form before midnight PST
```
