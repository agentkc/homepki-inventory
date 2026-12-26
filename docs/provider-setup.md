# UCM provider configuration

HomePKI Inventory supports authenticated, read-only UCM certificate
inventory. Use a dedicated read-only UCM API credential.

## Configuration files

All paths below are independent of HomePKI Manager:

- /etc/homepki-inventory/config.json
- /etc/homepki-inventory/providers.json
- /etc/homepki-inventory/credentials/ucm-example
- /etc/homepki-inventory/provider-access/operator.sha256

Configuration and credential files must be root:root, mode 0600,
regular files without symlinks or additional hard links.
Protect their parent directories.

For an isolated lab installation, create the directories:

    sudo install -d -o root -g root -m 0700 \
        /etc/homepki-inventory \
        /etc/homepki-inventory/credentials \
        /etc/homepki-inventory/provider-access

## Provider enrollment

Review docs/examples/providers.json before installing it.
The example is deliberately disabled.

Set the origin to your approved UCM HTTPS origin without API paths,
query parameters or embedded credentials.

Select the system trust profile or configure a named private CA
trust profile using the main Inventory configuration.

Each provider requires its own unique ID and credential reference.
Warning and critical thresholds are expressed in hours.

For a new installation only:

    sudo test ! -e /etc/homepki-inventory/providers.json && \
        sudo install -o root -g root -m 0600 \
        docs/examples/providers.json \
        /etc/homepki-inventory/providers.json

    sudoedit /etc/homepki-inventory/providers.json

Do not enable the provider until trust and credentials are configured.

## Upstream UCM credential

Obtain a dedicated read-only API credential from your UCM administrator.
Never place the credential in providers.json, source code or shell arguments.

Use sudoedit to create the corresponding credential file.

    sudoedit /etc/homepki-inventory/credentials/ucm-example
    sudo chown root:root /etc/homepki-inventory/credentials/ucm-example
    sudo chmod 600 /etc/homepki-inventory/credentials/ucm-example

The file contains one nonempty visible ASCII credential and,
optionally, one terminal newline.

## Inventory operator authorization

The operator token is separate from the upstream UCM credential
and the Zoraxy login session.

Generate a token and store its binary SHA-256 digest:

    sudo python3 -c 'import os, secrets, hashlib; os.umask(0o077); token = secrets.token_bytes(32); p = "/etc/homepki-inventory/provider-access/operator.sha256"; f = open(p, "x"); f.write(hashlib.sha256(token).hexdigest() + "\n"); f.close(); print(token.hex())'

The command refuses to overwrite an existing authorization file.
Save the displayed operator token securely in your password manager.
Do not share it or enter it into an untrusted page.

## Activation and verification

After completing configuration, enable the provider and restart
only HomePKI Inventory through the supported Zoraxy mechanism.

Access Inventory through Zoraxy's authenticated HTTPS interface.
Unlock the provider inventory with the operator token.

Verify certificate records, health warnings and evidence.
Confirm that locking the inventory clears the displayed records.

Do not expose the plugin's loopback port, disable TLS verification,
loosen credential permissions or use administrative UCM credentials.

This developer preview does not support certificate issuance,
renewal, deployment or private-key export.
