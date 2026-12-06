"""Start karne ke liye Sherlock Code:  python run.py 
and make sure virtual env me activate ho"""
import sys

from app import config, create_app

app = create_app()

if __name__ == "__main__":
    s = config.settings
    if s.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: binding to {s.host}. Sherlock Code has no user accounts; "
              "anyone who can reach this address can use it.", file=sys.stderr)
    print(f"Sherlock Code running on http://{s.host}:{s.port}  (Ctrl+C to stop)")
    # threaded: the progress page polls while the analysis runs in a worker thread
    app.run(host=s.host, port=s.port, debug=False, threaded=True, use_reloader=False)
