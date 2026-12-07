# Tree Experts Call Desk

Booking rates, coaching and call review for All Natural Tree Experts, built on CallRail tags and call recordings.

## What is in here

- `server.js`: the app server. Sign-in, roles, storage, and the calls to CallRail and Claude. API keys stay on the server.
- `public/index.html`: the Call Desk itself.
- `public/runtime.js`: connects the Call Desk page to this server.
- `public/login.html`, `public/users.html`: sign-in and the People page (owner only).
- `render.yaml`: tells Render what to create.

## Roles

| Role | Can do |
|---|---|
| CSR | See the dashboard, calls and coaching. Log follow-ups. |
| Manager | Everything a CSR can, plus sync from CallRail, change reasons, and edit Setup. |
| Owner | Everything, plus add and remove people on the People page. |

## Put it online with Render

1. In Render choose **New > Blueprint** and pick this repository.
2. Render asks for these values:
   - `OWNER_EMAIL` and `OWNER_PASSWORD`: your own login (password of 10 or more characters). Used once, to create the first owner.
   - `CALLRAIL_API_KEY`: in CallRail, open **Account Settings > API Keys > Create API V3 Key**.
   - `ANTHROPIC_API_KEY`: from console.anthropic.com under **API keys**. Needs a payment method; this is what reads the call transcripts.
   - `GOOGLE_CLIENT_ID`: leave empty to start with. See below.
3. Press **Apply**. When the service shows Live, open its address and sign in with the owner email and password.
4. Open **People** and add June, Paige and Nick with their roles.
5. Press **Sync now** on the dashboard. The first syncs bring in the past 30 days in batches, so press it a few times or leave the page open.

## Sign in with Google (optional)

1. In Google Cloud Console create an **OAuth client ID** of type **Web application**.
2. Add the app's Render address under **Authorized JavaScript origins**.
3. Put the client ID into `GOOGLE_CLIENT_ID` in Render and redeploy.

Only people already added on the People page can sign in with Google; their Google email must match.

## Things to know

- The Call Desk syncs when a manager or owner has it open (every 15 minutes) or presses Sync now.
- `CALLRAIL_ACCOUNT_ID` is already set to the All Natural Tree Experts account.
- Set `ANTHROPIC_MODEL` to change which Claude model reads the calls.
- To run it on a laptop: `npm install`, then `OWNER_EMAIL=you@example.com OWNER_PASSWORD=a-long-password npm start`. Without `DATABASE_URL` it stores data in `local-data.json`.

Updates pushed to `main` deploy to Render automatically (Render GitHub app installed on this repository).
