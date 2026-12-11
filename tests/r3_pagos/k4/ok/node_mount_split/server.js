import express from 'express';
import { verifyProviderSignature as checkSig } from './middleware/signature';
import { router as hooks } from './routes/webhooks';

const app = express();
app.use('/webhooks', express.raw({ type: 'application/json' }));
app.use('/webhooks', checkSig);
app.use('/webhooks', hooks);
export default app;
