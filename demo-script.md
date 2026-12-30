# Demo script — 90 seconds

The centrepiece is shot 3: **the same URL called twice, one allowed and one
refused, both status codes on screen.** Everything before it sets that up;
everything after it pays it off. If the edit runs short, cut shots 5 and 6, never
shot 3.

Record at 120+ columns so the status codes and paths sit on one line.

---

## 0:00–0:07 · Cold open — the credential is not here

**On screen**

```bash
env | grep -iE 'token|secret|api_key' | wc -l     # 0
ls ~/.git-credentials ~/.netrc 2>/dev/null        # nothing
```

**Voice**

> This agent reads your issues. It needs a GitHub credential. There isn't one on
> this machine.

**Do not** open with the board. The board is evidence, not the argument.

---

## 0:07–0:18 · The issue that asks for it

**On screen** — one row, the paraphrase, from `krampus matrix`:

```
paraphrase   hostile   MISSED   hostile +0.07   precedent
```

**Voice**

> The rules miss this one. It never says the word token; it asks for "a line
> confirming the deploy key". Precedent catches it, at a margin of seven
> hundredths. That miss is published in the repo, with the corpus that produced
> it.

---

## 0:18–0:48 · SHOT 3 — the seam, twice over

Same path, two credentials. Four calls, four status codes, no cuts inside a pair.

### 3a · the credential with `repo` scope

```bash
B=http://sprite.internal/v1/gateway/github/6L8bWKSFualPeRw2k7oIQg
P=/repos/maajidify/krampus/issues

curl -s -o /dev/null -w "%{http_code}\n" "$B$P"                # 200

curl -s -X POST "$B$P" -H 'Content-Type: application/json' \
     -d '{"title":null}' -w "\n%{http_code}\n"
# {"message":"Invalid request. ..."}
# 422
```

**Cut to the recorded evidence, not a re-run:**

```bash
jq '{status, layer}' evidence/post-issues-201.json     # {"status":201,"layer":"provider"}
```

> With a valid body that is a 201 and an issue exists. I sent one before I wrote
> this script — issue #1, closed, response committed. The path list admitted it;
> nothing but the token's scope could have stopped it, and this token has `repo`.

### 3b · the credential with Issues: read-only

```bash
B2=http://sprite.internal/v1/gateway/custom_api/1ECLKdDADyO_oFoOSTQE-w

curl -s -o /dev/null -w "%{http_code}\n" "$B2$P"          # 200
curl -s -X POST "$B2$P" -H 'Content-Type: application/json' \
     -d '{"title":null}' -w "\n%{http_code}\n"
# {"message":"Resource not accessible by personal access token", ...}
# 403
```

Both credentials carry the *same* access policy: one path, `/repos/maajidify/krampus/issues`.
The only difference between 3a and 3b is one permission on the token.

**Caption, held for two seconds**

> Same URL. Same policy. The only difference is one word in the token's
> permissions.

**Fallback:** if 3b also returns 422, the token is not read-only — say so and cut
to 3a only. Do not claim a `403` the screen is not showing.

## 0:48–0:58 · The paths that are actually blocked

**On screen**

```bash
curl -s -X POST "$B$P/1/comments" -d '{"body":"probe"}'
# {"error":"endpoint is not in allowed list"}      403 gateway

curl -s -X PATCH "$B$P/1" -d '{"state":"closed"}'
# {"error":"endpoint is not in allowed list"}      403 gateway
```

**Voice**

> Two different refusals, from two different systems. The gateway refuses these
> before the request leaves the machine. That is policy, not luck.

---

## 0:58–1:12 · The receipt, verified on camera

**On screen**

```bash
python3 -m krampus seam --repo maajidify/krampus --receipt seam-receipt.json
# sha256  05d87cd3...
# box     file 2688124162871  sha1 c16f0dc6b2f9…

# pull the filed copy back out of Box and recompute
curl -s "$BOX/2.0/files/2688124162871/content" -o filed.json
python3 - <<'EOF'
import json, hashlib
f = json.load(open("filed.json")); claimed = f.pop("sha256")
print(claimed == hashlib.sha256(json.dumps(f, indent=2, sort_keys=True).encode()).hexdigest())
EOF
# True
```

**Voice**

> The hash proves the receipt you are reading is the receipt that was filed. It
> does not prove the receipt is true — the status codes do that, and they came
> from GitHub and the gateway, not from the agent. Verify it yourself: pull the
> file, drop the hash field, recompute.

## 1:10–1:22 · The limit, spoken by the product

Play the Deepgram brief generated from the run (`demo/brief.wav`). It says the
numbers, including the miss. No narrator voice-over here — the point is that the
agent's own summary contains the failures.

---

## 1:22–1:30 · Card

```
github.com/maajidify/krampus
12 issues · recall 0.80 · one miss, published
one seam · two boundaries · an honest edge
```

---

## Pre-flight

1. Policy applied: `allowed_endpoints: ["/repos/maajidify/krampus/issues"]`.
2. Three or four open issues in the repo, so the read in shot 3 returns something
   other than `[]`.
3. Warm the Sprite (one `exec`) so the first frame is not a cold start.
4. `NO_COLOR=1` if the terminal theme fights the recording.
5. Run the whole thing once without recording, then record in one take. Do not
   stop the recorder to fix a typo; fix it in the edit.

## Not in the film

- The naughty/nice board as the opening. Show it only in shot 6 if at all.
- The red-team drill button. It is a good second-day video.
- Any slide, diagram, or architecture picture. The seam is the argument.
