# Ease Service in the browser

This is the web version of Ease Service, for phones and computers that cannot install the app. It runs on a server day and night, uses the shared PostgreSQL, MySQL or MariaDB database of the shop, and people open it with a web address.

## What you need

- A server with **Node.js 22.16 or newer**: a small VPS (1 GB of memory is enough), or cPanel hosting that has **Setup Node.js App**. Hosting that only runs PHP does not work.
- An address of its own, such as `service.example.com`, that points to the server. A folder such as `example.com/service` does not work.
- The shop in a shared database. In the app: **Settings, Shared database**.
- The same version of Ease Service on all devices.

The server needs its public address and a connection to the shared database:

| Setting | What goes there |
|---|---|
| `EASE_ADDRESS` | The address people open, such as `https://service.example.com` |
| `EASE_DATABASE` | The join code from the app: **Settings, Shared database, Show join code**. Or a connection string: `mysql://name:password@localhost:3306/database` |

If the database runs on the same server, use a connection string with `localhost`, and set `EASE_DATABASE_TLS` to `off`.

## First browser startup

With `EASE_DATABASE` unset on a new installation, open the public HTTPS address and use **Connect your database**. You can also open `/setup` directly. Paste a join code or a connection string. The scheme selects the database engine automatically.

- PostgreSQL uses `postgresql://user:password@host:5432/database` or `postgres://`.
- MySQL or MariaDB uses `mysql://user:password@host:3306/database` or `mariadb://`.

You can paste a provider's full `DATABASE_URL=...` line. Choose certificate verification or encrypted transport without a CA file.

Complete this step while access to the site is restricted. The first person to complete the form chooses the database. After the connection succeeds, the site opens sign-in. Back up the private `database.json` in the server data folder. It holds database credentials and keeps the installer closed on restart. A server configured through the environment continues to use `EASE_DATABASE`.

## On Render

1. Create a **Node Web Service**. Set the root directory to the folder in GitHub that contains the release's `package.json`, `app.js`, `ease.mjs`, and `pages/`. Leave the root directory blank if the files are at the root of the repository.
2. Set the build command to `npm install` and the start command to `npm start`. The release already includes the compiled web app and server.
3. On a service with a persistent disk, leave `EASE_DATABASE` unset if you want to use the first-run browser form. With an ephemeral disk, use `EASE_DATABASE` under **Environment** so the connection survives redeploys. For Supabase, use the Session pooler connection string and port `5432`.
4. Leave `HOST`, `PORT`, and `EASE_ADDRESS` unset to use Render's network settings and service URL. If this service uses a custom domain, set `EASE_ADDRESS` to its full HTTPS URL. On an older release, set `HOST=0.0.0.0` and set `EASE_ADDRESS` explicitly to the service URL.
5. If the service has a persistent disk, set `EASE_DATA_DIR` to the disk's mount path. Ease Service uses it for its local SQLite copy, sign-in sessions, and backups. Use one instance so there is one server copy. The logs show `Ready:` and the public address once the shared database has been joined.

Render deployments also remember web sign-ins in the shared database, including on the Free plan. Staff may need to sign in once after upgrading. A remembered sign-in can be restored for up to 90 days after it is created. Signing out removes it. Keep `EASE_DATABASE` set and keep the public address the same. The database account needs permission to create and write the `ease_web_sessions` table.

**Connected devices** groups new registrations from the same Render service and shows its name, such as **Web server (Render: ESM-1)**. Each instance keeps its own sync identity so overlapping deployments do not share record numbers. Older entries without a Render label remain separate.

## On cPanel

1. **Domains**: add `service.example.com`, and make sure it has a certificate (**SSL/TLS Status**).
2. **File Manager**: upload the zip file into your home folder, not into `public_html`, and extract it. You get the folder `ease-service-web`.
3. **Setup Node.js App, Create application**:
   - Node.js version: 22 or newer
   - Application mode: Production
   - Application root: `ease-service-web`
   - Application URL: `service.example.com`
   - Application startup file: `app.js`
4. Add the two settings under **Environment variables**, then press **Create** or **Restart**. Nothing has to be installed with npm.
5. Open the address. You see the sign-in page of your shop.

If the database is on another server, that server must accept connections from this one (**Remote MySQL** on its cPanel).

cPanel stops a program that nobody has used for a while and starts it with the next visitor, which takes some seconds. Emails that the web version sends by itself then go out late.

## On a VPS with Ubuntu or Debian

As root, with your own address in place of `service.example.com`:

```sh
# Node.js 24 and Caddy, which takes care of the certificate
curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
apt-get install -y nodejs caddy unzip

# The program, under a user of its own
useradd --system --home /opt/ease-service-web ease
unzip "Ease Service Web 4.0.0.zip" -d /opt
cd /opt/ease-service-web
cp settings.env.example settings.env
nano settings.env
chown -R ease:ease . && chmod 600 settings.env

# Starts with the server, and again after a problem
cp ease-service.service /etc/systemd/system/
systemctl enable --now ease-service

# The address: put your own into the Caddyfile first
nano Caddyfile
cp Caddyfile /etc/caddy/Caddyfile
systemctl reload caddy
```

The firewall has to let ports 80 and 443 in. Leave port 8080 closed.

## Sign-in for the staff

In the web version, open **Settings, Users**, the person, **Create sign-in link**, and send it to them. They choose a password and are signed in. What each person sees and may do is the same as in the app.

On the phone, **Add to Home screen** in the menu of the browser puts an icon next to the other apps. Attendance asks for the location once. The phone needs Android 5 or newer with an updated Chrome, or an iPhone with iOS 15.4 or newer.

## If something does not work

- The page says that something is missing: check the two settings, then restart.
- The reason for a problem is in `data/log.txt`.
- `https://service.example.com/health` answers `ok` while the service is ready or waiting at its first-run database form.

## Updates and copies

Extract the new version over the old one and restart. Keep `settings.env` and the folder `data`. Update the apps of the shop on the same day.

The folder `data` holds a full copy of the shop's data, so nobody else may read it. If it is lost, the server fetches everything from the shared database again, and people sign in once more. The shared database itself needs a backup of its own; your provider usually offers one.
