# SimpleNetworkInterface
A lightweight network monitoring and analysis tool: packet capture in C++, with the API and analysis in Python.

The primary goal of this project is to learn network programming, packet capture, and traffic analysis while developing a practical tool for monitoring and understanding activity on my home network.

## Goals
**Network Analysis:** Capture and analyze network traffic to better understand how devices communicate.

**Device Management:** Allow for manual labeling and grouping network devices by MAC address.

**Traffic Monitoring:** Track network usage over time (bandwidth consumption, packet counts).

**Modern UI:** Develop a more modern interface, hopefully a bit better than WireShark

**Security Analysis:** Explore potential malware detection (very tentative goal).

## Layout
| Folder | What it is |
|---|---|
| [capture/](capture/) | C++ capture agent: sniffs the mirror port and writes usage to the database |
| [api/](api/) | FastAPI service that serves the database's contents |
| [reports/](reports/) | Python analysis and graphs (pandas, matplotlib, Jupyter) |
| [db/](db/) | PostgreSQL schema migrations shared by all of the above |
| [deploy/](deploy/) | Server config and setup notes |
| [docs/](docs/) | Architecture notes |

Each folder has its own README with setup steps.

## Status
Still in development. If you'd like to help me or collaborate on this effort, you can email me thru:
- zmax9999@proton.me
