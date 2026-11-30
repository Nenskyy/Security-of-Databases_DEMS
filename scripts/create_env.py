import pathlib
import getpass
import secrets

#Prevent bad passwords
FORBIDDEN = ("'", "\\", "\n", "\r")

def ask(prompt, secret=False, default=None) -> str | None:
    """
    Prompt until we get a value that is safe to write into .env.
    Args:
        prompt (str): What to display on the screen for the prompt.
        secret (bool, optional): If true, will hide the user's input.
        default (str, optional): If set and no value is provided,
        will return this instead of prompting a second time.

    Returns:
        str: The string value the user entered.
    """
    while True:
        value = getpass.getpass(prompt) if secret else input(prompt)
        if not value and default is not None:
            return default
        if not value:
            print("Value cannot be empty.")
        elif any(c in value for c in FORBIDDEN):
            print("Value cannot contain single quotes ('), backslashes (\\) or newlines.")
        else:
            return value

print("Reminder: Run this only in root directory.")
#Create the env file, which will store our hugegraph environment variables
#Will not overwrite one that already exists, if a user wants to run full
# setup again, they need to delete the file manually
env_file = pathlib.Path(__file__).parent.parent / ".env"
if env_file.exists():
    raise Exception(".env already exists; will not overwrite.")

#Port number for the HugeGraph server instance, will only be used over
# localhost, so does not need to be HTTPS. A real scenario, this would be
# secured via TLS as well
port = "8080"
#port = input("Enter port used for graph database. If using default port 8080, leave empty.")
#if port == "":
#    port = "8080"

#Get our username for the hubble graph instance
username = ask("Enter the new admin username: ")
#Get our password for the hubble graph instance
pw = ask("Enter the new admin password: ", True)

#TODO We do not encrypt the password in the .env file, this can be read by
# anyone accessing the server. To be checked if we can encrypt the password
content = f"BASE_URL='http://localhost:{port}" + "'\n" + \
    f"HUGEGRAPH_USERNAME='{username}" + "'\n" + \
    f"HUGEGRAPH_ADMIN_PASSWORD='{pw}" + "'\n" + \
    f"HUGEGRAPH_AUTH_TOKEN_SECRET='{secrets.token_hex(32)}" + "'\n"

#Create our default roles for use in the Hubble instance
for role, default_pw in [
    ("PROJECT_ADMIN_PASSWORD", "admin_pw"),
    #No longer used
    #("EDITOR_PASSWORD", "editor_pw"),
    ("CONTRIBUTOR_PASSWORD", "contributor_pw"),
    ("SESSION_USER_PASSWORD", "session_pw"),
    ("VIEWER_PASSWORD", "viewer_pw"),]:
    role_pw = ask(f"Enter {role}. If empty, default password is"
                  f" {default_pw}: ",
             secret=True, default=default_pw)
    content += f"{role}='" + role_pw + "'\n"
    
#Write the data to the .env file
env_file.write_text(content)
#Make sure the file can be read by the owner only, do not want other users to
# read it
env_file.chmod(0o600)

print("Created private .env")