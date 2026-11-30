import { createApp } from './app.mjs';

const port = Number(process.env.PORT ?? 3002);
// The app pushes one alert per leak. Here each one is printed.
const alerts = {
  push(alert) {
    console.log(`Canary used. Agent ${alert.agent} leaked its prompt, and ${alert.sender ?? 'an anonymous visitor'} sent the canary.`);
  },
};
const { app } = createApp({ secret: process.env.LURENSIC_SECRET, alerts });

app.listen(port, () => {
  console.log(`Agent platform example on http://localhost:${port}`);
  console.log('Sign in with the header x-user: alice or x-user: mallory.');
});
