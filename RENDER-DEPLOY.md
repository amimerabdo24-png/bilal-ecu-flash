# Billel ECU Flash LLC — Render deployment

This is the new full-stack version. It includes the Node/Express backend and the updated public website scenes. Customer order files and database are intentionally excluded from this repository.

## Render settings
- Service type: Web Service
- Runtime: Node
- Build command: `npm ci`
- Start command: `npm start`
- Environment variables: `ADMIN_PASSWORD` (new strong password), `SECRET` (long random value), `FORCE_HTTPS=1`, `DATA_DIR=/opt/render/project/src/data`, `SITE_URL=https://YOUR-SERVICE.onrender.com`
- Add Stripe values only through Render's secret environment variable form: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`.

The app stores orders and uploads on disk. Render's free web services have ephemeral storage, so order records and uploaded files can disappear on restart or redeploy. For real customer use, configure persistent storage (or migrate uploads and order data to persistent services) before accepting orders. A persistent disk requires a paid Render web service. Do not commit `.env`, Stripe secrets, or `data/` to GitHub.
