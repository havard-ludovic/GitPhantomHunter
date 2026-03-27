import requests
import subprocess
import os
import sys

class PhantomHunter:
    def __init__(self, repo_path, search_pattern, token=None):
        self.repo_full_name = repo_path
        self.owner = repo_path.split('/')[0]
        self.repo_name = repo_path.split('/')[1]
        self.pattern = search_pattern
        self.token = token
        self.found_shas = set()
        self.target_users = {self.owner}
        self.local_dir = f"./hunt_{self.repo_name}"
        self.batch_size = 200 # Number of prefixes per GraphQL query
        
        # Headers for the REST and GraphQL APIs
        self.headers = {"User-Agent": "Mozilla/5.0"}
        if self.token:
            self.headers["Authorization"] = f"Bearer {self.token}"

    def get_public_data(self, url):
        """Retrieves data via REST (manages the token if present)."""
        try:
            response = requests.get(url, headers=self.headers, timeout=10)
            if response.status_code == 200:
                return response.json()
            return []
        except: return []

    def post_graphql(self, query):
        """Send a request to the GraphQL API (a token is strongly recommended)."""
        url = "https://api.github.com/graphql"
        try:
            response = requests.post(url, json={'query': query}, headers=self.headers, timeout=20)
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 401:
                print("\n[!] GraphQL error: Authentication failed (invalid or missing token).")
            return None
        except Exception as e:
            print(f"\n[!] GraphQL network error: {e}")
            return None

    def identify_interactors(self):
        print(f"[*] Identification of users associated with {self.repo_full_name}...")
        contr_url = f"https://api.github.com/repos/{self.repo_full_name}/contributors"
        for user in self.get_public_data(contr_url):
            self.target_users.add(user['login'])
        
        issues_url = f"https://api.github.com/repos/{self.repo_full_name}/issues/comments"
        for comment in self.get_public_data(issues_url):
            self.target_users.add(comment['user']['login'])

    def scan_user_events(self, username):
        print(f"[*] Scan of events for user : {username}...")
        url = f"https://api.github.com/users/{username}/events"
        events = self.get_public_data(url)
        for event in events:
            if event['type'] == 'PushEvent':
                for commit in event['payload'].get('commits', []):
                    self.found_shas.add(commit['sha'])
            elif event['type'] == 'CommitCommentEvent':
                self.found_shas.add(event['payload']['comment']['commit_id'])

    def check_fork_activity(self):
        print("[*] Analysis of fork activity ...")
        forks_url = f"https://api.github.com/repos/{self.repo_full_name}/forks"
        forks = self.get_public_data(forks_url)
        for f in forks:
            if f['size'] > 0 or f['pushed_at'] > f['created_at']:
                print(f"[!] Suspicious fork : {f['full_name']} (Owner: {f['owner']['login']}, Size: {f['size']}, Pushed at: {f['pushed_at']}, Created at: {f['created_at']})")
                self.target_users.add(f['owner']['login'])

    def hunt_graphql_ghosts(self, prefix_len=4):
        """Replace brute_force_sha_prefixes with an aliased GraphQL approach."""
        if not self.token:
            print("[!] The GraphQL brute-force method requires a --token to work.")
            return

        all_prefixes = [f"{i:0{prefix_len}x}" for i in range(16**prefix_len)]
        print(f"[*] GraphQL brute-force attack on {len(all_prefixes)} prefixes (Batch: {self.batch_size})...")

        for i in range(0, len(all_prefixes), self.batch_size):
            batch = all_prefixes[i : i + self.batch_size]
            fields = []
            for pfx in batch:
                # On demande l'OID (SHA-40) et le login de l'auteur
                f = f'p{pfx}: object(expression: "{pfx}") {{ __typename oid ... on Commit {{ author {{ user {{ login }} }} }} }}'
                fields.append(f)
            
            query = f'{{ repository(owner: "{self.owner}", name: "{self.repo_name}") {{ {" ".join(fields)} }} }}'
            data = self.post_graphql(query)
            
            if not data or "data" not in data or not data["data"]["repository"]:
                continue

            repo_data = data["data"]["repository"]
            for pfx in batch:
                obj = repo_data.get(f"p{pfx}")
                if obj and obj["__typename"] == "Commit":
                    full_sha = obj["oid"]
                    author = obj.get("author", {}).get("user", {}).get("login", "unknown")
                    print(f"\n[!] Prefix  {pfx} -> Commit found : {full_sha} (Author: {author})")
                    if self.inspect_sha(full_sha):
                        print("[*] Target identified. End of brute-force attack.")
                        os._exit(0)

            # Progress bar
            done = i + len(batch)
            sys.stdout.write(f"\r[*] Progress: [{done}/{len(all_prefixes)}] {done*100//len(all_prefixes)}%")
            sys.stdout.flush()

    def inspect_sha(self, sha):
        """Checks a SHA via REST API and local file and displays the line containing the correct flag."""
        print(f"\nSHA check: {sha}")
        # 1. REST API request
        api_data = self.get_public_data(f"https://api.github.com/repos/{self.repo_full_name}/commits/{sha}")
        if api_data and 'files' in api_data:
            for f in api_data['files']:
                patch = f.get('patch', '')
                if patch and self.pattern.lower() in patch.lower():
                    print(f"\n[!!!] MATCH FOUND in {f['filename']} !")
                    for line in patch.splitlines():
                        if self.pattern.lower() in line.lower():
                            print(f" > FLAG: {line.strip('+- ')}\n")
                    return True

        # 2. Fallback Git Local (if fetchable)
        try:
            subprocess.run(["git", "fetch", "origin", sha], cwd=self.local_dir, capture_output=True)
            show_cmd = subprocess.run(["git", "show", sha], cwd=self.local_dir, capture_output=True, text=True)
            if self.pattern.lower() in show_cmd.stdout.lower():
                print(f"\n[!!!] MATCH FOUND via local Git !")
                for line in show_cmd.stdout.splitlines():
                    if self.pattern.lower() in line.lower():
                        print(f" > FLAG: {line.strip('+- ')}")
                return True
        except: pass
        return False

    def run(self, do_brute=False):
        if not os.path.exists(self.local_dir):
            print(f"[*] Cloning of {self.repo_full_name}...")
            subprocess.run(["git", "clone", f"https://github.com/{self.repo_full_name}.git", self.local_dir], capture_output=True)

        # 1 & 4. Discovery
        self.check_fork_activity()
        self.identify_interactors()

        # 2. Scan events
        for user in list(self.target_users):
            self.scan_user_events(user)

        # 3. Verification of collected SHA values (REST/Events)
        if self.found_shas:
            print(f"[*] Analysis of {len(self.found_shas)} SHAs collected ...")
            for sha in self.found_shas:
                self.inspect_sha(sha)
        
        # 5. GraphQL Brute Force (if requested)
        if do_brute:
            self.hunt_graphql_ghosts()

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print('Usage: python GitPhantomHunter.py <owner/repo> "<pattern>" [--brute] [--token <token>]')
    else:
        repo = sys.argv[1]
        pat = sys.argv[2]
        brute_flag = "--brute" in sys.argv
        token_val = sys.argv[sys.argv.index("--token") + 1] if "--token" in sys.argv else None
        
        hunter = PhantomHunter(repo, pat, token=token_val)
        hunter.run(do_brute=brute_flag)
