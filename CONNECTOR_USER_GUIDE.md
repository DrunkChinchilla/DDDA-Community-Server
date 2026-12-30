# Windows Connector

1. Build the Connector using the [README](README.md), or check the SHA-256 of a reviewed build against its release page using `Get-FileHash .\DDDA-Connector.exe -Algorithm SHA256` in PowerShell.
2. Get the Gateway address and an individual Access Key from your operator. Start the Connector normally, enter the address and key, and select **Connect**. Use any optional configuration supplied by your operator. The Access Key belongs to the Community Gateway. Keep it private.
3. After the Gateway check, the Connector asks for Windows administrator approval to map `game-server-dd.gog.com` to `127.0.0.1` in the hosts file. The game then reaches the Connector on your computer. The helper manages that entry and the Connector verifies the remote Gateway certificate. Game files and saves are untouched.
4. Launch the original GOG game after connecting. When finished, close the game, select **Disconnect**, and approve restoring the hosts entry when prompted.

If the app stopped unexpectedly, reopen it and use **Recover hosts**. If it reports a hosts conflict or cannot verify ownership, ask the operator for help before editing the file. A failed game connection can be retried in the game. If a gift may already have been sent, ask the operator to check the journal before sending it again.

Report the Connector version, what you tried, the status message and what appeared in the game. Keep Access Keys and unrelated account information out of reports.
