# YTU SRun Portal CLI (Python)

A command-line tool for Yantai University campus network authentication (SRun). It supports login, logout, and querying the current online status.

## Features

- Implements the SRun xEncode algorithm and the custom Base64 alphabet.
- Subcommands for `login`, `logout`, and `info`.
- Human-readable output and `--json` for machine-readable output.
- Smart logout: auto-detects the current online account and IP before logging out.

## Requirements

- Python 3
- `requests`

Install dependencies:

```bash
pip install requests
```

## Usage

```bash
python main.py --help
```

### Login

```bash
python main.py login -u "your_username@cmcc" -p "your_password"
```

### Info

```bash
python main.py info
python main.py info --json
```

### Logout

```bash
python main.py logout
```

## Exit Codes

- 0: Success
- 1: Invalid arguments or authentication failure

## Defaults

- Auth server: `202.194.116.116`
- `ac_id`: `5`
- Client OS name: `Linux`

## Directory Structure

```
.
├── .gitignore
├── LICENSE
├── main.py
└── README.md
```

## License

MIT
