# Galaxy Presence Server

This small server lets Galaxy Client users see the **Galaxy logo in front of each other's names**, on the nametag above the head.
Only players who use Galaxy get the logo, and only Galaxy users can see it.

- It needs no database and has no dependencies. It is one file (`server.js`) and runs on Node.js 18 or newer.
- Sign-in is checked with Mojang, the same way an online-mode Minecraft server checks it. Nobody can fake being a Galaxy user, and your Microsoft or Minecraft token is never sent to this server.
- It also works on cracked (offline-mode) servers, because it matches the offline UUID as well.

---

## Deploy for free on Render (about 5 minutes)

### 1. Put the files on GitHub
1. Go to **github.com**. Sign up or log in for free.
2. Click **+**, then **New repository**. Name it `galaxy-presence` and click **Create repository**.
3. On the new repository page, click **"uploading an existing file"**.
4. Drag in these 3 files: `server.js`, `package.json` and `render.yaml`. Then click **Commit changes**.

### 2. Create the server on Render
1. Go to **render.com** and click **Get Started**. Sign in **with GitHub**.
2. Click **+ New**, then **Web Service**, and pick your `galaxy-presence` repository. You may need to click "Configure account" to give Render access.
3. Fill in the settings:
   - **Language / Runtime:** Node
   - **Build Command:** `echo ok`
   - **Start Command:** `node server.js`
   - **Instance Type:** **Free**
4. Click **Deploy Web Service**. Wait until it says **Live**, which takes 1–3 minutes.

### 3. Check it and copy the link
- At the top of the page you'll see a link like `https://galaxy-presence-abcd.onrender.com`.
- Open it in your browser. It should show:
  `{"ok":true,"service":"galaxy-presence","online":0}`
- **Send that link to me**, and I will build it into the Galaxy JAR.

> Optional: you can also set the link yourself, without a new JAR. Edit
> `.minecraft/config/galaxy/presence.properties` and add
> `url=https://galaxy-presence-abcd.onrender.com`

---

## Good to know
- **The free plan sleeps** after 15 minutes when nobody is online. The first Galaxy player who starts the game wakes it up, which takes about 1 minute. After that, logos appear within about 20 seconds of joining a server.
- **Everyone must use the new Galaxy JAR.** Players on the old JAR are not detected.
- The `online` number on the link page shows how many Galaxy users are online right now.
- To turn the feature off on one PC, put `enabled=false` in `presence.properties`.

## API (for reference)
| Endpoint | Body | Reply |
|---|---|---|
| `POST /v1/auth` | `{username, serverId}` (after Mojang `joinServer`) | `{token, uuid}` |
| `POST /v1/heartbeat` | `{token, plus}` every 60 s | `{ok}` / 401 = sign in again |
| `POST /v1/online` | `{token, plus, uuids:[...]}` every 20 s | `{online:[...], plus:[...]}` |
| `GET /` or `/health` | – | `{ok, online}` |

## Client password + owner control panel (#22)

- Control panel: `https://galaxy-presence.onrender.com/admin`
- Galaxy Client 1.21.11 asks for a password at launch and checks it with `POST /v1/unlock`.
- Default password (until you change it): `242424`.

Settings in Render (your service -> Environment):

| Key | Value |
|---|---|
| `ADMIN_KEY` | a long secret only you know - you type it to log in to the panel |
| `RENDER_API_KEY` | Render -> Account Settings -> API Keys -> Create API Key. Lets the panel save the new password for good (it is stored as `PASS_1_21_11`, hashed, and the service redeploys). |

Without `RENDER_API_KEY` a changed password only lasts until the free server restarts.
