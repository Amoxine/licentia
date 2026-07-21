import { app } from './app';
import { env } from './config/env';

const start = async () => {
  try {
    await app.listen({ port: env.PORT, host: env.HOST });
  } catch (err) {
    app.log.error(err);
    process.exit(1);
  }
};

const gracefulShutdown = async (signal: string) => {
  app.log.info(`Received ${signal}, starting graceful shutdown...`);
  try {
    await app.close();
    app.log.info('Server closed successfully.');
    process.exit(0);
  } catch (err) {
    app.log.error(err as Error, 'Error during server close');
    process.exit(1);
  }
};

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

start();
