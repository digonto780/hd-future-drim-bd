# HD FUTURE DRIM BD EARNING — online starter

This is a starter project for a task-link page and a manual withdrawal-request workflow.

## What it does
- Public task card, tutorial link, wallet name/address, minimum withdrawal.
- Public withdrawal form. Requests are saved in SQLite on the server.
- Admin login, task/payment display settings, request list, and status updates.
- Passwords are not collected from task websites; never ask users for passwords, OTPs, or backup codes.

## Run locally
1. Install Node.js 20 or newer.
2. Copy `.env.example` to `.env`.
3. Change `ADMIN_USERNAME`, `ADMIN_PASSWORD`, and `SESSION_SECRET` to private, strong values.
4. In this folder run `npm install`, then `npm start`.
5. Open `http://localhost:3000`.

## Hosting
Deploy this folder to a Node.js host that supports persistent disk storage. Set the same environment variables in the host dashboard and mount persistent storage for `data.sqlite` and `sessions.sqlite`. Without persistent storage, saved requests may disappear after a restart/redeploy. Use HTTPS. Do not share the `.env` file.

## Important
This project does not send money, verify earnings on VK Surfing, or connect to Binance/Volet/bKash APIs. Admins must independently verify requests and make any payment manually. Do not advertise a guaranteed earning or payout. Before accepting real users, test thoroughly, publish clear terms/privacy/refund policies, and ensure you have permission to use each third-party task link and logo.
