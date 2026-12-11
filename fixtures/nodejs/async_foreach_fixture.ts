// FIXTURE-RULES: ASYNC_FOREACH, FLOATING_PROMISE
// forEach drops the promises of an async callback; a promise-returning call left as a bare statement inside an async
// function is never observed. for...of, Promise.all(map), await, return, void and .catch are quiet.
import { Request, Response } from 'express';

export async function syncAll(items: Item[]) {
  items.forEach(async (item) => { // EXPECT: ASYNC_FOREACH
    await db.upsert(item);
  });
  for (const item of items) {
    await db.upsert(item); // SAFE: sequential await
  }
  await Promise.all(items.map(async (item) => db.upsert(item))); // SAFE
  items.forEach((item) => cache.delete(item.id)); // SAFE: sync callback
  items.forEach(async (item) => { cache.delete(item.id); }); // SAFE: async but nothing awaited
}

async function audit(entry: string): Promise<void> {
  await db.insert('audit', entry);
}

const notify = async (userId: string) => {
  await mailer.send(userId);
};

export function createHandler(sendInvoiceEmail: (invoice: Invoice) => Promise<string>) {
  return async function handler(req: Request, res: Response) {
    const invoice = await store.finalize(req.params.id);
    sendInvoiceEmail(invoice); // EXPECT: FLOATING_PROMISE
    audit('finalized'); // EXPECT: FLOATING_PROMISE
    await notify(invoice.userId); // SAFE: awaited
    void notify(invoice.userId); // SAFE: deliberate fire-and-forget
    notify(invoice.userId).catch((err) => log.error(err)); // SAFE: rejection handled
    format(invoice); // SAFE: not known to return a promise
    return res.json(invoice);
  };
}

export function main() {
  audit('boot'); // SAFE: not inside an async function (top-level kick-off)
}

class Worker {
  async flush(): Promise<void> {
    await queue.drain();
  }

  async stop() {
    this.flush(); // EXPECT: FLOATING_PROMISE
    await this.flush();
  }
}

class Wallet {
  async refreshBalance() {
    try {
      this.balance = await contract.balanceOf(this.address);
    } catch (error) {
      this.errorMessage = error.message;
    }
  }

  async deposit() {
    await contract.deposit(this.amount);
    this.refreshBalance(); // SAFE: the callee catches everything, its promise cannot reject
  }
}
