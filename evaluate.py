"""
Runs all 30 labeled tickets through your live API and measures accuracy, speed and cost.
Usage (Windows cmd):  python evaluate.py https://YOUR-API-ID.execute-api.us-east-1.amazonaws.com/triage
Needs no extra installs and no AWS keys: it only calls your API URL.
"""
import json, sys, time, urllib.request

# Price per 1 million tokens, USD (same for Anthropic API and Bedrock on Haiku 4.5; check the pricing page if you change models)
PRICE_INPUT_PER_M = 1.00    # Claude Haiku 4.5: $1 per million input tokens
PRICE_OUTPUT_PER_M = 5.00   # Claude Haiku 4.5: $5 per million output tokens

url = sys.argv[1]
tickets = json.load(open("tickets.json"))
rows, cat_ok, sev_ok, sev_close = [], 0, 0, 0
total_in = total_out = 0
latencies = []

for t in tickets:
    req = urllib.request.Request(url, data=json.dumps({"ticket": t["ticket"]}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            res = json.loads(r.read())
    except Exception as e:
        print(f"#{t['id']}: ERROR {e}")
        rows.append({**t, "error": str(e)})
        continue
    wall = time.time() - start
    latencies.append(wall)
    total_in += res["meta"]["input_tokens"]; total_out += res["meta"]["output_tokens"]
    c = res["category"] == t["expected_category"]
    s = res["severity"] == t["expected_severity"]
    close = abs(int(res["severity"][-1]) - int(t["expected_severity"][-1])) <= 1
    cat_ok += c; sev_ok += s; sev_close += close
    mark = ("OK " if c else "XX ") + ("OK " if s else "XX ")
    print(f"#{t['id']:>2} {mark} got {res['category']}/{res['severity']}  "
          f"expected {t['expected_category']}/{t['expected_severity']}  {wall:.1f}s")
    rows.append({**t, "got": res, "seconds": round(wall, 2)})
    time.sleep(1)  # stay under the API throttle

n = len(latencies)
cost = total_in / 1e6 * PRICE_INPUT_PER_M + total_out / 1e6 * PRICE_OUTPUT_PER_M
latencies.sort()
print("\n========== RESULTS ==========")
print(f"Tickets answered:        {n} / {len(tickets)}")
if n:
    print(f"Category accuracy:       {cat_ok}/{n} = {cat_ok/n:.0%}")
    print(f"Severity exact match:    {sev_ok}/{n} = {sev_ok/n:.0%}")
    print(f"Severity within 1 level: {sev_close}/{n} = {sev_close/n:.0%}")
    print(f"Average time per ticket: {sum(latencies)/n:.1f} s  (median {latencies[n//2]:.1f} s)")
    print(f"Tokens: {total_in} in / {total_out} out  (avg {total_in//n} in, {total_out//n} out)")
    if PRICE_INPUT_PER_M:
        print(f"Cost for all {n}: ${cost:.4f}   per ticket: ${cost/n:.5f}")
    else:
        print("Cost: fill in PRICE_INPUT_PER_M / PRICE_OUTPUT_PER_M at the top to see cost")
json.dump(rows, open("eval_results.json", "w"), indent=2)
print("Full answers saved to eval_results.json")
