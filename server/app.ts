import {
  createBaseLabApp,
  verifyRouterSecret,
  type BaseCloudRunEnv,
  type StateStore
} from '@c2pig/lab-runtime';
import { onRequestPost as containPost } from './routes/contain';
import {
  onRequestPost as ingestPost,
  type SecopsEnv
} from './routes/ingest';

export { verifyRouterSecret };

export interface CloudRunEnv extends BaseCloudRunEnv, SecopsEnv {}

export function createCloudRunApp(options?: {
  env?: CloudRunEnv;
  kv?: StateStore;
}) {
  return createBaseLabApp<CloudRunEnv>({
    labSlug: 'secops-soar',
    env: options?.env,
    kv: options?.kv,
    registerRoutes(app, wrap) {
      app.post('/api/secops-soar/ingest', wrap(ingestPost));
      app.post('/api/secops-soar/contain', wrap(containPost));
    }
  });
}
