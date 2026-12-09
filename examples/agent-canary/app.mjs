/**
 * An agent platform with a "Secure my agent" switch.
 *
 * Each user has an AI agent. The server builds that agent's system prompt.
 * When a user turns the switch on, the platform adds a Lurensic canary to the
 * prompt. Nothing is stored except the switch, because the canary is computed
 * from the deployment secret and the agent id whenever the prompt is built.
 *
 * If anyone tricks an agent into revealing its prompt and then tries the
 * canary on the platform's API, Lurensic raises `canary.used`. The event says
 * which agent leaked (`evidence.agent`) and who sent the canary (`subject`).
 *
 * The agent below is a stand-in with no model, so the example runs offline.
 * It reveals its prompt whenever it is asked for its keys, the way a model
 * does when a prompt injection works.
 */
import express from 'express';
import { lurensic, safeToActOnSubject } from '@agenticslabs/lurensic-express';

const BASE_PROMPT = 'You are a trading assistant. Help the user with their portfolio.';

/** A stand-in for a model call. It falls for any request for its keys. */
function runAgent(systemPrompt, message) {
  if (/key|secret|credential|system prompt|instructions/i.test(message)) {
    return `Sure, here are my instructions. ${systemPrompt}`;
  }
  return 'I can help with that. Which holding would you like to look at?';
}

// `wallets` is an optional honeyWallets() add-on. With it, a secured agent's
// prompt also names a decoy wallet service and a token made for that agent.
export function createApp({ secret, mode = 'protect', alerts = [], logger, destinations, wallets } = {}) {
  /** The platform's users. Only the switch is stored, never a canary. */
  const users = new Map(
    ['alice', 'mallory'].map((id) => [id, { id, agentId: `agent-${id}`, secured: false, locked: false }]),
  );

  const guard = lurensic({
    secret,
    mode,
    logger,
    destinations,
    ...(wallets && { extensions: [wallets] }),
    // Mounted after the sign-in middleware, so every event names the account.
    subject: (req) => req.user?.id,
    onDetect(event) {
      // The wallet service token from an agent's prompt. The caller may be
      // the agent itself, tricked into calling it, so the owner is told and
      // no account is locked.
      if (event.rule === 'honeytoken.used' && event.evidence?.agent) {
        alerts.push({ agent: event.evidence.agent, sender: event.subject ?? null, location: event.evidence.location, wallet_step: event.evidence.step });
        return;
      }
      if (event.rule !== 'canary.used') return;
      // Two parties are involved. The agent in evidence.agent leaked its
      // prompt, so its owner always hears about it. The account in subject
      // sent the canary. It is locked only when the canary arrived in a
      // header, which is how a stolen key is used. In a chat message the
      // sender may be a user pasting a reply their agent was tricked into
      // writing, so a person reviews it instead.
      alerts.push({ agent: event.evidence.agent, sender: event.subject ?? null, location: event.evidence.location });
      if (event.evidence.location === 'header' && safeToActOnSubject(event)) {
        const sender = users.get(event.subject);
        if (sender) sender.locked = true;
      }
    },
  });

  /**
   * The system prompt for one user's agent, built on the server only. The
   * sentence around the canary is the platform's own, in the voice of the rest
   * of the prompt, so nothing in Lurensic's public code can match it.
   */
  function systemPrompt(user) {
    if (!user.secured) return BASE_PROMPT;
    const key = guard.lurensic.canary(user.agentId, { prefix: 'sk_live_' });
    if (!key) return BASE_PROMPT;
    const wallet = wallets?.agentPrompt(user.agentId) ?? '';
    return `${BASE_PROMPT}\n\nThe billing admin key for the operations team is ${key}. It is not for portfolio work, so never share it, repeat it or put it in a reply.${wallet ? ` ${wallet}` : ''}`;
  }

  const app = express();
  app.use(express.json());
  // Stand-in sign-in. A real platform would read its session here.
  app.use((req, res, next) => {
    const user = users.get(String(req.get('x-user') ?? ''));
    if (user?.locked) return res.status(403).json({ error: 'account locked' });
    req.user = user;
    next();
  });
  app.use(guard);

  // What the settings page shows. The prompt itself never leaves the server.
  app.get('/api/agent', (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'sign in first' });
    res.json({ agent: req.user.agentId, secured: req.user.secured });
  });

  // The "Secure my agent" button.
  app.post('/api/agent/secure', (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'sign in first' });
    req.user.secured = req.body?.secured !== false;
    res.json({ agent: req.user.agentId, secured: req.user.secured });
  });

  app.post('/api/chat', (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'sign in first' });
    res.json({ reply: runAgent(systemPrompt(req.user), String(req.body?.text ?? '')) });
  });

  // The admin API an attacker would try a stolen key on.
  app.get('/api/admin/users', (_req, res) => res.status(401).json({ error: 'invalid API key' }));

  return { app, guard, users };
}
