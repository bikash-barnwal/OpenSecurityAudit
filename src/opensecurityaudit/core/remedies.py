"""What to do about a weakness: short steps for the engineer, and a test that shows whether the fix works.

The checks are meant for your own test system. They name what to send and what has to happen, without attack code.
"""

from __future__ import annotations

from dataclasses import dataclass

from .registry import RULES


@dataclass(frozen=True, slots=True)
class Remedy:
    steps: tuple[str, ...]
    check: str = ""


_ROTATE = ("Make a new key at the provider and put it in the secret store or the environment.", "Switch the old key off. Deleting it from the code isn't enough, because it stays in the Git history.", "Look in the provider's log for uses that you don't know.")
_LOGIN = "Call it without a login. The answer has to be 401."

REMEDIES: dict[str, Remedy] = {
    # Outside input
    "inj.cmd": Remedy(("Start the program directly with a list of arguments (execFile, subprocess.run([...])), without a shell.", "Allow only values from a fixed list or a strict pattern.", "Refuse values that begin with a dash, because the program may read them as options."), "Send a value with a semicolon and a second command that only prints a word. The word must not appear."),
    "inj.code": Remedy(("Remove eval or exec. Use a parser, or a table that maps names to functions.", "If users need formulas, use a small expression library that has no access to the system."), "Send a sum such as 7*7. The answer must not be 49."),
    "inj.sql": Remedy(("Pass the value as a parameter ($1, ?, %s) and never join it into the text.", "Pick column and table names from a fixed list, since they can't be parameters."), "Send a single quote. The answer has to be a normal result or a clean 400, not a database error."),
    "inj.nosql": Remedy(("Turn the value into plain text or a number before the query.", "Refuse objects in the request where a single value is expected."), "Send an object instead of text in the field. The answer has to be 400."),
    "inj.ssti": Remedy(("Load templates from files only.", "Hand the input to the template as a variable."), "Send the template syntax for 7*7. The page has to show it as text."),
    "inj.deser": Remedy(("Read the data as JSON, or use the safe loader (yaml.safe_load).", "Check the shape with a schema."), "Send data in the old format. It has to be refused."),
    "inj.path": Remedy(("Build the full path, resolve it, and check that it is still inside the allowed folder.", "Better: let the user pick an id, and look the file name up yourself."), "Ask for a name with ../ in it, plain and encoded. The answer has to be 400 or 404."),
    "inj.ssrf": Remedy(("Allow only hosts from a fixed list.", "Resolve the name, refuse private and link-local addresses, and connect to the address that you checked.", "Switch redirects off, or check each new address the same way."), "Send http://127.0.0.1 and http://169.254.169.254. Both have to be refused before a request goes out."),
    "inj.xss": Remedy(("Let the template engine escape the value, or set it as text (textContent).", "Where HTML has to be allowed, clean it with a maintained library.", "Add a content security policy without 'unsafe-inline' as a second line."), "Save <b>test</b> as a value. The page has to show the characters and not bold text."),
    "client.raw-html": Remedy(("Print the value as text.", "Where HTML has to be allowed, clean it with a maintained library right before it is printed."), "Save <b>test</b> as a value. The page has to show the characters and not bold text."),
    "inj.redirect": Remedy(("Accept only paths on your own site, or addresses from a list.", "Refuse values that start with // or a backslash."), "Send another site as the target. The visitor has to stay on yours."),
    "inj.massassign": Remedy(("Copy only the fields that the user may set, by name.", "Refuse unknown fields in the schema."), "Send an extra field such as role. The stored record must not change in it."),
    "inj.proto": Remedy(("Use a Map for keys that come from outside.", "Refuse __proto__, constructor and prototype."), "Send a key named __proto__. A new empty object must not have the value."),
    "inj.regex": Remedy(("Escape the value before it becomes part of a pattern.", "Limit its length, or use an engine without backtracking (RE2)."), "Send a pattern that is slow on purpose to a test system. The answer has to come within a second."),
    "file.upload-name": Remedy(("Store the file under a new random name.", "Check the type by content and allow only the few that you need.", "Serve uploads from another domain, as a download."), "Upload a file with the extension .html. It must not open as a page on your site."),
    # Logins and rights
    "auth.missing": Remedy(("Put the login check in front of the whole router, and list the public routes by name.", "Check inside the handler that this user may do this."), _LOGIN),
    "auth.server-action": Remedy(("Check the session as the first line of the action. A server action is a public address.", "Check that the user may touch this object."), "Send the same request without cookies. Nothing may change."),
    "auth.middleware-only": Remedy(("Check the session again where the data is read or changed.", "Keep Next.js up to date."), _LOGIN),
    "authz.object-owner": Remedy(("Add the owner or the tenant to the query, for example WHERE id = $1 AND owner_id = $2.", "Answer 404 if nothing fits, so that the id isn't confirmed."), "Log in as user B and ask for an object of user A. The answer has to be 404 or 403."),
    "authz.client-role": Remedy(("Take the role and the owner from the session or the database, never from the request.",), "Send role=admin as a normal user. The role must not change."),
    "authz.admin-open": Remedy(("Add a role check to the whole admin router.",), "Call the route as a normal user. The answer has to be 403."),
    "auth.jwt-unverified": Remedy(("Use the verifying function, with a fixed algorithm and your key.", "Check expiry, issuer and audience."), "Change one letter in a token. The answer has to be 401."),
    "auth.jwt-no-expiry": Remedy(("Give login tokens a short life, such as 15 minutes, and use refresh tokens that you can revoke.",), "Use a token after its time. The answer has to be 401."),
    "auth.fixed-key": Remedy(("Make a new random key of at least 32 bytes and read it from the environment.", "Refuse to start if it is missing. Don't fall back to a default.", "Expect every current login to end."), "Start the application without the setting. It has to stop with a clear message."),
    "auth.plain-password": Remedy(("Hash passwords with Argon2id, scrypt or bcrypt.", "Move the old ones at the next login, then delete the plain column."), "Look at the stored value of a test account. It must not be the password."),
    "auth.fast-hash": Remedy(("Hash passwords with Argon2id, scrypt or bcrypt.", "Move the old ones at the next login."), "Look at a stored value. It has to start with the name of the new method."),
    "crypto.no-integrity": Remedy(("Switch to AES-256-GCM with a new random nonce for each message.", "If CBC has to stay, add an HMAC over nonce and data, and check it before you decrypt.", "Answer every failure with the same message."), "Change one byte of an encrypted value and send it. The answer must be the same as for any other wrong value."),
    "crypto.plain-http": Remedy(("Change the address to https.", "Send the key in the Authorization header and not in the address.", "Replace the key, since it was sent as readable text."), "Search the code for http:// with a key. Nothing but local addresses may remain."),
    "auth.weak-cost": Remedy(("Use Argon2id, or raise the cost: at least 12 for bcrypt, 600,000 rounds for PBKDF2 with SHA-256.", "Don't let a request or a setting lower it.", "Hash old passwords again at the next login."), "Time one hash on the server. It should take about a tenth of a second or more."),
    "log.whole-request": Remedy(("Log an id and the few fields that you need.", "Remove passwords, tokens and card numbers in the logger itself, as a second net."), "Send a login with a made-up password and search the log for it."),
    "auth.weak-random": Remedy(("Use the system's secure generator: crypto.randomBytes, crypto.randomUUID, or Python's secrets.",)),
    "auth.no-login-limit": Remedy(("Limit attempts for each account and for each address, in a store that all servers share.",), "Try a wrong password 20 times. Later tries have to get 429."),
    "auth.cookie-httponly": Remedy(("Set HttpOnly, Secure and SameSite on the login cookie.",), "Type document.cookie in the browser console. The login cookie must not be listed."),
    "api.cors-any": Remedy(("List the sites that may call the API.", "Never send back the caller's origin unchecked."), "Send the header Origin: https://other.example. The answer must not allow it."),
    "api.webhook-unsigned": Remedy(("Check the sender's signature over the raw body, with a constant-time comparison.", "Refuse old timestamps."), "Post the same event with a wrong signature. The answer has to be 400 or 401."),
    "api.debug-on": Remedy(("Switch debug off in production, and read it from the environment with off as the default.",), "Open an address that doesn't exist. The page must not show code or settings."),
    "api.error-detail": Remedy(("Send a general text and an error id. Write the detail to the log.",), "Cause an error. The answer must not name tables, files or versions."),
    "api.unused-guard": Remedy(("Import the package where the application starts, and put it in front of the routes.", "Or remove it, so that nobody relies on it."), "Look at the answer's headers, or send many requests, and see the protection work."),
    # Hosted databases
    "baas.no-rls": Remedy(("Run: alter table <name> enable row level security;", "Write one policy for each operation, tied to auth.uid().", "Look for tables that were made in the dashboard, since those aren't in the migrations."), "Ask the REST address for the table with only the public key. The answer has to be empty."),
    "baas.open-policy": Remedy(("Replace (true) with a condition on the caller, such as auth.uid() = user_id.", "Write separate policies for select, insert, update and delete.", "Move private columns into their own table if the rest is public."), "Read and change a row of another user with a normal account. Both have to fail."),
    "baas.user-metadata": Remedy(("Keep roles and tenants in app_metadata or in a table that only the server can write.", "Read them from there in the policy."), "Change your own user_metadata as a normal user. Your rights must stay the same."),
    "baas.view-bypass": Remedy(("Create the view with (security_invoker = true). That needs Postgres 15 or newer.", "Or run: revoke all on <view> from anon, authenticated;"), "Read the view with the public key. Only allowed rows may come back."),
    "baas.firebase-open": Remedy(("Ask for request.auth, and compare the owner with request.auth.uid.", "Check the shape of the data in the rule."), "Read and write without a login in the rules simulator. Both have to be denied."),
    # Secrets
    "secret.key": Remedy(_ROTATE), "secret.private-key": Remedy(_ROTATE), "secret.database": Remedy(_ROTATE), "secret.named": Remedy(_ROTATE), "secret.history": Remedy(_ROTATE), "infra.secret-literal": Remedy(("Set a new password and keep it in the secret manager. Read it from there in this file.", "Switch the old one off, because it stays in the Git history."), "Search the repository for the variable. Only a reference may be left."),
    "client.public-secret": Remedy(("Move the call that needs the secret to the server.", "Rename the variable, so that the build no longer puts it in the page.", "Switch the old key off. Everyone who opened the site could read it."), "Build the site and search the output for the value."),
    "ai.browser-key": Remedy(("Call the model from your server and let the browser talk to that.", "Switch the old key off and set a spending limit."), "Search the built files for the key's first letters."),
    "log.secret": Remedy(("Log an id or the last four characters.", "Clean the old logs, and replace the credential if others could read them.")),
    # Packages and versions
    "dep.known-flaw": Remedy(("Move to the first version without the flaw, and run your tests.", "If another package brings it in, update that one or set an override.", "If you can't update now, check whether you use the affected part, and write down why it can wait."), "Scan again. The package must be gone from the list."),
    "dep.known-exploited": Remedy(("Update this today. It is being used in real attacks.", "Look for signs of misuse from before the update."), "Scan again. The package must be gone from the list."),
    "dep.malicious": Remedy(("Take the machines that installed it off the network.", "Replace every credential that they could reach.", "Remove the package and install again from a clean lockfile."),),
    "dep.end-of-life": Remedy(("Pick the oldest version that still gets fixes and lasts at least a year.", "Raise it on a branch, run the tests, and read the list of breaking changes.", "Change every place: image, version file, pipeline and cloud settings."), "Scan again, and ask the running system for its version."),
    "dep.no-lockfile": Remedy(("Create the lockfile and commit it.", "Install with the strict command in the pipeline (npm ci, uv sync --locked)."), "Delete the install folder and run the strict command. It has to work without changing the lockfile."),
    # Cloud
    "infra.open-port": Remedy(("Take the rule away, and reach the machine through Session Manager, a VPN or a bastion.", "If it has to stay, allow only your own addresses.", "Put databases in a private subnet."), "Connect from a network that isn't yours. It has to time out."),
    "infra.public-bucket": Remedy(("Switch 'Block public access' on for the bucket and for the account.", "Serve public files through a CDN with origin access control.", "Write rights for exact roles and never for everyone."), "Open a file's address in a private window. The answer has to be 403."),
    "infra.wide-iam": Remedy(("Read the access report of the role to see what it really uses.", "Name those actions and resources, and remove the star.", "Set a permissions boundary on roles that create other roles."), "Run the normal jobs, then try an action that isn't needed. It has to be denied."),
    "infra.iam-escalation": Remedy(("Name the exact role ARNs in iam:PassRole, and add the condition iam:PassedToService.", "Take away the rights that change policies, or set a permissions boundary.", "Use a separate deployment role that people can't take."), "Check the role with the IAM policy simulator, for iam:PassRole on an administrator role."),
    "infra.open-trust": Remedy(("Name the account or role that may take this role.", "For partners, also ask for an external id."), "Take the role from an account that isn't on the list. It has to fail."),
    "infra.oidc-trust": Remedy(("Compare the 'sub' value with your exact repository and branch or environment.", "Check 'aud' as well."), "Run a workflow on another branch that asks for the role. It has to fail."),
    "infra.public-policy": Remedy(("Name the accounts or roles as the principal.", "If a service needs access, add conditions on aws:SourceArn and aws:SourceAccount."), "Use the resource from another account. It has to be denied."),
    "infra.confused-deputy": Remedy(("Add source_arn and source_account to the permission.",), "Look at the function's policy. It has to hold the condition."),
    "infra.open-function": Remedy(("Set the login type to AWS_IAM if only your own systems call it.", "If it has to be public, check a signature or a token first, and limit how many copies may run."), "Call the address without credentials. The answer has to be 403, or 401 from your own check."),
    "infra.open-api": Remedy(("Add a JWT, Lambda or IAM authorizer to the routes that aren't public.", "Write down which routes are public on purpose."), "Call each route without a token. Only the public ones may answer."),
    "infra.public-db": Remedy(("Switch the public address off and put the database in a private subnet.", "Allow the port only from the application's security group."), "Connect from outside the network. It has to time out."),
    "infra.no-encryption": Remedy(("Switch encryption on. An existing database has to be moved through an encrypted copy of a snapshot.", "Plan the downtime for the switch."), "Ask the cloud for the setting of the new resource. It has to say encrypted."),
    "infra.metadata-v1": Remedy(("Set http_tokens to 'required'.", "Set the hop limit to 1 unless containers need the metadata."), "Ask the metadata address without a token, on the machine. The answer has to be 401."),
    "infra.open-cluster": Remedy(("Switch the private address on and limit the public one to your own networks.",), "Call the address from another network. It has to time out."),
    # Containers and pipelines
    "docker.root": Remedy(("Add a user and a USER line at the end of the Dockerfile.", "Give that user only the folders that it writes to."), "Run 'id' in the container. The number must not be 0."),
    "k8s.docker-socket": Remedy(("Remove the mount. Use a build tool that needs no daemon, or a small proxy that allows single calls.",)),
    "ci.untrusted-checkout": Remedy(("Use the pull_request trigger for everything that runs the change.", "Split the job: build without secrets, then publish from the main branch."), "Open a test pull request from a fork that prints the names of its variables. No secret may be there."),
    "ci.injection": Remedy(("Put the value in an env entry, and use it in the script as a quoted shell variable.",), "Open a pull request with quotes and a dollar sign in the title. The job has to treat them as text."),
    "ci.unpinned-action": Remedy(("Replace the tag with the full commit id and keep the version as a comment.", "Let Dependabot or Renovate raise it."),),
    "ci.long-lived-key": Remedy(("Create a role that trusts your repository and branch through OIDC.", "Give the job the permission id-token: write and use the role.", "Delete the access key."), "Run the pipeline after the key is deleted."),
    # AI and developer machines
    "ai.output-to-sink": Remedy(("Read the model's answer as data with a fixed schema.", "Allow only named actions with checked values.", "Escape it like user input before it is shown."), "Put an instruction into a document that the model reads. Nothing may happen beyond the text."),
    "ai.dangerous-tool": Remedy(("Replace the general tool with small ones that do one thing.", "Run it in a sandbox without secrets and network.", "Ask a person before it changes something."),),
    "ai.vector-no-tenant": Remedy(("Add the tenant from the session to every search, inside the database query.",), "Search as customer A for a text that only customer B has. Nothing may come back."),
    "ws.agent-text": Remedy(("Read the file as plain text, with invisible characters shown.", "Find out who added it. If you don't know them, delete it, and replace the credentials of machines whose agent read it."),),
    "ws.agent-hook": Remedy(("Read the command and the script behind it.", "Remove it if nobody on the team can explain it."),),
    "crypto.tls-off": Remedy(("Remove the setting.", "For a certificate authority of your own, add its certificate to the trusted ones."), "Connect to a server with a self-signed certificate. It has to fail."),
    "fail.open-auth": Remedy(("Deny in the catch block, and write the error to the log.",), "Make the check fail, for example by stopping its database. The answer has to be 401 or 503."),
}


def remedy(rule: str, fallback: str) -> Remedy:
    """Every finding gets at least the general advice of its rule."""
    return REMEDIES.get(rule) or Remedy((RULES[rule].fix or fallback,) if rule in RULES else (fallback,))
