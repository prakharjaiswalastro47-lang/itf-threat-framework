# NeuroSOC — Neuromorphic AI Security Operations Centre

A real-time cybersecurity dashboard with:
- **LIF Neuron** spike-based threat scoring
- **Isolation Forest** anomaly detection
- **RL Agent** (ε-greedy Q-learning) for adaptive response
- **Correlation Engine** for multi-event attack chain detection
- Automated response pipeline (block, quarantine, escalate)

---

## 🚀 Deploy to Vercel (Recommended)

### Option A — Vercel CLI (fastest)

```bash
npm i -g vercel
vercel login
vercel --prod
```

### Option B — GitHub + Vercel Dashboard

1. Push this folder to a GitHub repo:
   ```bash
   git init
   git add .
   git commit -m "Initial NeuroSOC deployment"
   git remote add origin https://github.com/YOUR_USER/neurosoc.git
   git push -u origin main
   ```

2. Go to [vercel.com/new](https://vercel.com/new) → **Import Git Repository**

3. Select your repo → Vercel auto-detects Next.js → click **Deploy**

That's it. No environment variables needed (fully client-side).

---

## 🛠 Local Development

```bash
npm install
npm run dev
# Open http://localhost:3000
```

## 📦 Build for Production

```bash
npm run build
npm start
```

---

## Project Structure

```
neurosoc/
├── components/
│   └── NeurosocApp.jsx   ← Your original component (unchanged)
├── pages/
│   ├── _app.jsx          ← Global CSS injection
│   └── index.jsx         ← Entry point (SSR disabled for engine)
├── styles/
│   └── globals.css       ← CSS reset
├── public/               ← Static assets (favicon, etc.)
├── next.config.js
├── vercel.json
└── package.json
```
