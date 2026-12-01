import sys
import os

# Enable UTF-8 for Windows console if supported
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from feature_extractor import predict_url

def display_result(result):
    threat = result["threat_class"]
    risk = result["risk_score"]
    prob = result["phishing_probability"]
    url = result["url"]
    reasons = result["risk_reasons"]

    if threat == "Safe":
        badge = "[ SAFE ] (OK)"
    elif threat == "Suspicious":
        badge = "[ SUSPICIOUS ] (!)"
    else:
        badge = "[ DANGEROUS ] (ALERT)"

    print("\n" + "=" * 60)
    print(f" URL:            {url}")
    print(f" Status:         {badge}")
    print(f" Risk Score:     {risk} / 100")
    print(f" Phishing Prob:  {prob * 100:.1f}%")
    print("-" * 60)
    print(" Security Analysis / Reasons:")
    for r in reasons:
        print(f"   * {r}")
    print("=" * 60 + "\n")

def main():
    print("============================================================")
    print("   [TraceX] Real-Time Phishing & URL Threat Scanner         ")
    print("============================================================")

    # If URL passed via command-line arguments
    if len(sys.argv) > 1:
        url = sys.argv[1]
        res = predict_url(url)
        display_result(res)
        return

    # Interactive loop
    print("Enter any URL to analyze (or type 'exit' or 'quit' to stop):\n")
    while True:
        try:
            url_input = input("Enter URL > ").strip()
            if not url_input:
                continue
            if url_input.lower() in ("exit", "quit", "q"):
                print("Exiting TraceX Scanner. Goodbye!")
                break

            result = predict_url(url_input)
            display_result(result)
        except (KeyboardInterrupt, EOFError):
            print("\nExiting TraceX Scanner. Goodbye!")
            break

if __name__ == "__main__":
    main()
