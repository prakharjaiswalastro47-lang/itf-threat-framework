import dynamic from 'next/dynamic';
import Head from 'next/head';

// Disable SSR for the engine-heavy component (uses browser APIs + Math.random)
const NeurosocApp = dynamic(() => import('../components/NeurosocApp'), {
  ssr: false,
  loading: () => (
    <div style={{
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      height: '100vh',
      background: '#060e1a',
      color: '#60a5fa',
      fontFamily: 'monospace',
      fontSize: 14,
      letterSpacing: '0.1em',
    }}>
      ◈ NEUROSOC INITIALISING…
    </div>
  ),
});

export default function Home() {
  return (
    <>
      <Head>
        <title>NeuroSOC — AI-Powered Security Operations</title>
        <meta name="description" content="Neuromorphic AI security operations centre with real-time threat detection, correlation, and automated response." />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <link rel="icon" href="/favicon.ico" />
      </Head>
      <NeurosocApp />
    </>
  );
}
