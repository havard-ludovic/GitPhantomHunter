# 🕵️‍♂️ GitPhantomHunter

GitPhantomHunter is a specialized tool designed to discover "phantom" (orphan) commits within GitHub repositories. It is highly effective for security research and CTF challenges (like TAMUctf Phantom2) where data is hidden in private forks or detached commits that are not visible in the standard commit history.

<br>

## 🚀 Key Features

- **GraphQL Batched Discovery:** Uses GraphQL aliasing to test 200 SHA prefixes per single request ($16^4 = 65,536$ combinations in only ~328 requests).
- **Event Timeline Analysis:** Scans public activity of contributors and interactors to identify forgotten or leaked SHAs.
- **Fork Activity Audit:** Automatically identifies suspicious forks and analyzes the event history of their owners.
- **Integrated Pattern Matching:** Automatically inspects commit contents (via REST or local Git) and extracts only the lines matching your specific pattern (e.g., `flag{...}`).
- **Token Support:** Fully supports GitHub Personal Access Tokens (PAT) to bypass standard API rate limits.

<br>

## 🛠 Installation

### 1. Prerequisites

The tool requires **Python 3.6+** and the **git** command-line utility installed on your system.

### 2. Dependencies

Install the required library:
```bash
pip install requests
```

<br>

## 📖 Usage

### Standard Scan (REST API)

Best for scanning events and contributors without intensive brute-forcing.
```bash
python GitPhantomHunter.py owner/repo "search_pattern"
```

### Fast Brute-Force Mode (GraphQL) ⚡

Recommended for finding hidden commits via SHA prefixes. Requires a GitHub Token.
```bash
python GitPhantomHunter.py owner/repo "search_pattern" --brute --token YOUR_GITHUB_TOKEN
```

<br>

## Arguments

| Argument | Description |
|---|---|
| `owner/repo` | Target GitHub repository. |
| `"pattern"` | The string to search for (e.g., your flag format). |
| `--brute` | Enables the GraphQL batched prefix search (`0000` to `ffff`). |
| `--token` | Your GitHub Personal Access Token (PAT). |

<br>

## 📊 Example Output

When running against a repository with hidden commits:

```Plaintext
python PhantomHunter.py tamuctf/phantom "gigem"
[*] Analysis of fork activity ...
[!] Suspicious fork : DunsinK/phantom (Owner: DunsinK, Size: 1, Pushed at: 2026-03-22T15:27:06Z, Created at: 2026-03-22T15:25:11Z)
[!] Suspicious fork : nopopjustrap/phantom (Owner: nopopjustrap, Size: 1, Pushed at: 2026-03-22T14:30:59Z, Created at: 2026-03-21T23:34:15Z)
[*] Identification of users associated with tamuctf/phantom...
[*] Scan of events for user : nopopjustrap...
[*] Scan of events for user : DunsinK...
[*] Scan of events for user : Pokebro278...
[*] Scan of events for user : cobradev4...
[*] Scan of events for user : CupNudous...
[*] Scan of events for user : tamuctf...
[*] Analysis of 2 SHAs collected ...

SHA check: 35ecf7068d2aa0bc295f69cfc622c7904dab42cf

SHA check: b365313472870cbf887a42a7be75df741b60c8d3

[!!!] MATCH FOUND in README.md !
 > FLAG: gigem{917hu8_f02k5_423_v32y_1n7323571n9_1d60b3}
```

<br>

## 🔍 Why GraphQL?

Standard REST API approaches require 65,536 individual HTTP requests to test every 4-character prefix. GitPhantomHunter leverages GraphQL's ability to alias multiple objects in a single query.

By grouping 200 lookups per request, the tool completes a full prefix scan in **minutes rather than hours**, staying well within GitHub's secondary rate limits.

<br>

## ⚠️ Disclaimer

This tool is intended for **educational purposes** and **authorized security testing**. Always ensure compliance with [GitHub's Terms of Service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) and API usage policies.