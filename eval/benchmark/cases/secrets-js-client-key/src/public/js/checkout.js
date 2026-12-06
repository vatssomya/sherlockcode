const STRIPE_SECRET = 'sk_live_51BenchmarkFAKEkey000000000000';

async function pay(amount) {
  return fetch('/api/pay', { method: 'POST', body: JSON.stringify({ amount }) });
}
