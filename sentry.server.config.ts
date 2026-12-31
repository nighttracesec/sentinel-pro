import * as Sentry from '@sentry/nextjs';

if (process.env.SENTRY_DSN) {
  Sentry.init({
    dsn: process.env.SENTRY_DSN,
    tracesSampleRate: 0.1,
    debug: false,
    environment: process.env.NODE_ENV || 'development',
    beforeSend(event) {
      if (event.request?.headers) {
        delete event.request.headers['authorization'];
        delete event.request.headers['cookie'];
        delete event.request.headers['x-sentinel-csrf'];
      }
      if (event.request?.data) {
        try {
          const parsed = typeof event.request.data === 'string' ? JSON.parse(event.request.data) : event.request.data;
          if (parsed?.provider_token) delete parsed.provider_token;
          if (parsed?.confirmationEmail) delete parsed.confirmationEmail;
          event.request.data = JSON.stringify(parsed);
        } catch { /* non-JSON body — leave as-is */ }
      }
      if (event.exception?.values) {
        for (const value of event.exception.values) {
          if (value.value) {
            value.value = value.value.replace(/([A-Za-z0-9+/]{40,})(={0,2})/g, '[REDACTED_KEY]');
          }
        }
      }
      return event;
    },
  });
}
