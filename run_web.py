"""Direct launcher for the interactive Cryptanalysis Workbench Web UI."""

from crypto_bench.web import start_web_server

if __name__ == "__main__":
    start_web_server(host="127.0.0.1", port=8050, open_browser=True)
