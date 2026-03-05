---
description: Run the Streamlit dashboard for the Egyptian National Cyber Defense System
---

// turbo-all

## Steps

1. Run the Streamlit dashboard:

```
py -m streamlit run dashboard/app.py --server.port 8501
```

2. The dashboard will open automatically at **http://localhost:8501**

3. The dashboard auto-refreshes every 60 seconds and generates 5 new log entries daily.

## Notes
- If port 8501 is already in use, the command will fail. Kill the previous instance first or use a different port.
- To stop the server, press `Ctrl+C` in the terminal.
