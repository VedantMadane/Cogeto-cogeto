import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';

/**
 * zitadel-init branding.
 *
 * The login screen and every invitation, verification and password-reset mail
 * are the two surfaces a person meets before the product itself, and Zitadel's
 * defaults put the vendor's name, logo and purple on both. The init replaces
 * them through the label policy while it still holds the bootstrap PAT.
 *
 * What these assertions protect, all of it learned against a live v4.17.1
 * rather than assumed:
 *
 *   - the ORDER. Images upload to the PREVIEW policy; only _activate makes
 *     any of it visible, so an implementation that uploads and stops leaves an
 *     instance that looks exactly unbranded;
 *   - the FULL REPLACE. UpdateLabelPolicy resets every field left out, so the
 *     policy body must state all of them;
 *   - the WIRE FORMAT. The asset endpoints take multipart/form-data, the only
 *     non-JSON call in this file, and a malformed part is a 400 nobody reads;
 *   - PROPORTION. A stack shipped without an image says which one and brands
 *     the rest: branding is not security, and refusing to finish provisioning
 *     over a logo would take an instance down for a picture.
 *
 * The script is imported (it only provisions when RUN) and its transport is
 * injected, except in the wire-format test, which stands up a throwaway HTTP
 * server and lets the REAL transport talk to it.
 */
const INIT_PATH = path.resolve(
  process.cwd(),
  '../..',
  'project/infra/docker/zitadel-init/init.mjs',
);
const initModule = pathToFileURL(INIT_PATH).href;
const BRAND_DIR = path.resolve(process.cwd(), '../..', 'assets/brand');

type Outcome = { status: number; body?: unknown };
type Asset = { slot: string; urlField: string; file: string; shows: string };
type Init = {
  BRAND_POLICY: Record<string, string | boolean>;
  BRAND_ASSETS: Asset[];
  readBrandAsset: (file: string, dir?: string) => Buffer | null;
  uploadBody: (
    filename: string,
    contentType: string,
    bytes: Buffer,
  ) => { upload: { filename: string; contentType: string; bytes: Buffer } };
  ensureBranding: (
    pat: string,
    options?: {
      call?: (method: string, apiPath: string, body: unknown, token?: string) => Promise<Outcome>;
      readAsset?: (file: string) => Buffer | null;
    },
  ) => Promise<void>;
};

const load = async (): Promise<Init> => (await import(initModule)) as unknown as Init;

/** A fresh module instance whose module-load constants come from `env`. */
let cacheBust = 0;
const loadWithEnv = async (env: Record<string, string>): Promise<Init> => {
  for (const [key, value] of Object.entries(env)) vi.stubEnv(key, value);
  cacheBust += 1;
  return (await import(`${initModule}?branding=${cacheBust}`)) as unknown as Init;
};

afterEach(() => {
  vi.unstubAllEnvs();
});

/** A transport that answers from a script and records what it was asked. */
const transport = (answer: (method: string, apiPath: string, body: unknown) => Outcome) => {
  const calls: { method: string; path: string; body: unknown }[] = [];
  return {
    calls,
    call: async (method: string, apiPath: string, body: unknown): Promise<Outcome> => {
      calls.push({ method, path: apiPath, body });
      return answer(method, apiPath, body);
    },
  };
};

/** The active policy a fully branded instance answers with. */
const brandedPolicy = (init: Init, extra: Record<string, unknown> = {}) => ({
  ...init.BRAND_POLICY,
  ...Object.fromEntries(
    init.BRAND_ASSETS.map((a) => [a.urlField, `https://example.test/${a.slot}`]),
  ),
  ...extra,
});

const fakeBytes = (file: string) => Buffer.from(`png:${file}`);

describe('zitadel-init branding: what is shipped', () => {
  it('every image the policy names is actually in the repository, as a PNG', async () => {
    // The mail template embeds the logo as a remote <img> and mail clients do
    // not render SVG, so an SVG here would be a blank box in every invitation.
    const { BRAND_ASSETS, readBrandAsset } = await load();
    expect(BRAND_ASSETS).toHaveLength(4);
    for (const asset of BRAND_ASSETS) {
      expect(asset.file.endsWith('.png'), `${asset.slot} is not a PNG`).toBe(true);
      const bytes = readBrandAsset(asset.file, BRAND_DIR);
      expect(bytes, `${asset.file} is missing from assets/brand`).not.toBeNull();
      // The PNG signature: a renamed SVG would sail past a suffix check.
      expect(bytes!.subarray(0, 8)).toEqual(
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      );
    }
  });

  it('reads nothing rather than throwing when an image is not on the box', async () => {
    const { readBrandAsset } = await load();
    expect(readBrandAsset('not-a-file.png', BRAND_DIR)).toBeNull();
  });

  it('states every colour field, because the update REPLACES the policy', async () => {
    const { BRAND_POLICY } = await load();
    for (const key of [
      'primaryColor',
      'backgroundColor',
      'warnColor',
      'fontColor',
      'primaryColorDark',
      'backgroundColorDark',
      'warnColorDark',
      'fontColorDark',
      'hideLoginNameSuffix',
      'disableWatermark',
      'themeMode',
    ]) {
      expect(BRAND_POLICY, `${key} would be reset to Zitadel's default`).toHaveProperty(key);
    }
    // The watermark is the one field the compose file also sets, and only for
    // an instance being created: they must not disagree.
    expect(BRAND_POLICY.disableWatermark).toBe(true);
  });
});

describe('zitadel-init branding application', () => {
  it('sets the colours, uploads every image, and activates LAST', async () => {
    const init = await load();
    const t = transport((method, apiPath) => {
      if (method === 'GET' && apiPath === '/admin/v1/policies/label') {
        return { status: 200, body: { policy: brandedPolicy(init) } };
      }
      return { status: 200, body: {} };
    });
    await init.ensureBranding('pat', { call: t.call, readAsset: fakeBytes });

    const steps = t.calls.map((c) => `${c.method} ${c.path}`);
    expect(steps).toEqual([
      'PUT /admin/v1/policies/label',
      'POST /assets/v1/instance/policy/label/logo',
      'POST /assets/v1/instance/policy/label/logo/dark',
      'POST /assets/v1/instance/policy/label/icon',
      'POST /assets/v1/instance/policy/label/icon/dark',
      'POST /admin/v1/policies/label/_activate',
      'GET /admin/v1/policies/label',
    ]);
    // Nothing is visible until the activation, so it must come after the last
    // upload, not between them.
    expect(steps.indexOf('POST /admin/v1/policies/label/_activate')).toBeGreaterThan(
      steps.lastIndexOf('POST /assets/v1/instance/policy/label/icon/dark'),
    );
    expect(t.calls[0]!.body).toEqual(init.BRAND_POLICY);
  });

  it('sends each image as its own file, by name and as PNG', async () => {
    const init = await load();
    const t = transport((method, apiPath) =>
      method === 'GET' && apiPath === '/admin/v1/policies/label'
        ? { status: 200, body: { policy: brandedPolicy(init) } }
        : { status: 200, body: {} },
    );
    await init.ensureBranding('pat', { call: t.call, readAsset: fakeBytes });

    const uploads = t.calls.filter((c) => c.path.startsWith('/assets/'));
    expect(uploads).toHaveLength(init.BRAND_ASSETS.length);
    for (const [i, asset] of init.BRAND_ASSETS.entries()) {
      expect(uploads[i]!.body).toEqual(
        init.uploadBody(asset.file, 'image/png', fakeBytes(asset.file)),
      );
    }
  });

  it('brands what it has and NAMES what it does not, instead of failing the install', async () => {
    const init = await load();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const missing = init.BRAND_ASSETS[1]!;
    const t = transport((method, apiPath) =>
      method === 'GET' && apiPath === '/admin/v1/policies/label'
        ? {
            status: 200,
            // The slot that was never uploaded carries no URL, and that must
            // not read as "did not stick".
            body: { policy: brandedPolicy(init, { [missing.urlField]: undefined }) },
          }
        : { status: 200, body: {} },
    );

    await init.ensureBranding('pat', {
      call: t.call,
      readAsset: (file) => (file === missing.file ? null : fakeBytes(file)),
    });

    const uploaded = t.calls.filter((c) => c.path.startsWith('/assets/')).map((c) => c.path);
    expect(uploaded).not.toContain(`/assets/v1/instance/policy/label/${missing.slot}`);
    expect(uploaded).toHaveLength(init.BRAND_ASSETS.length - 1);
    expect(warn.mock.calls.flat().join(' ')).toContain(missing.file);
    warn.mockRestore();
  });

  it('fails loudly when a colour did not stick, naming the field and both values', async () => {
    const init = await load();
    const t = transport((method, apiPath) =>
      method === 'GET' && apiPath === '/admin/v1/policies/label'
        ? { status: 200, body: { policy: brandedPolicy(init, { primaryColor: '#5469d4' }) } }
        : { status: 200, body: {} },
    );
    await expect(
      init.ensureBranding('pat', { call: t.call, readAsset: fakeBytes }),
    ).rejects.toThrow(/primaryColor is "#5469d4", wanted #21c29a/);
  });

  it('fails loudly when an uploaded image is absent from the ACTIVE policy', async () => {
    // The failure this catches: uploads land on the preview, the activation is
    // refused or lost, and the instance keeps showing the vendor's logo while
    // the job reports success.
    const init = await load();
    const t = transport((method, apiPath) =>
      method === 'GET' && apiPath === '/admin/v1/policies/label'
        ? { status: 200, body: { policy: init.BRAND_POLICY } }
        : { status: 200, body: {} },
    );
    await expect(
      init.ensureBranding('pat', { call: t.call, readAsset: fakeBytes }),
    ).rejects.toThrow(/carries no logo, logo\/dark, icon, icon\/dark after upload and activation/);
  });

  it('treats an omitted false as false: proto-JSON drops them entirely', async () => {
    const init = await load();
    // hideLoginNameSuffix is false and therefore absent from the answer; a
    // naive comparison would read that as drift and fail every run.
    const answered = { ...brandedPolicy(init) };
    delete (answered as Record<string, unknown>).hideLoginNameSuffix;
    const t = transport((method, apiPath) =>
      method === 'GET' && apiPath === '/admin/v1/policies/label'
        ? { status: 200, body: { policy: answered } }
        : { status: 200, body: {} },
    );
    await expect(
      init.ensureBranding('pat', { call: t.call, readAsset: fakeBytes }),
    ).resolves.toBeUndefined();
  });

  it('fails loudly when an upload is refused rather than activating a half-branded policy', async () => {
    const init = await load();
    const t = transport((method, apiPath) =>
      apiPath.startsWith('/assets/')
        ? { status: 413, body: { message: 'too large' } }
        : { status: 200, body: {} },
    );
    await expect(
      init.ensureBranding('pat', { call: t.call, readAsset: fakeBytes }),
    ).rejects.toThrow(/brand asset upload failed for logo \(413\)/);
    expect(t.calls.map((c) => c.path)).not.toContain('/admin/v1/policies/label/_activate');
  });
});

describe('zitadel-init branding wire format', () => {
  it('uploads a real multipart part the receiving side can read back byte for byte', async () => {
    // The only non-JSON call in the file. Nothing else here exercises the
    // transport itself, so this one stands up a server and reads the bytes off
    // the wire: a mangled part is a 400 that would only ever show up on a
    // customer's first install.
    const policyShape = await load();
    const received: { contentType?: string; body: Buffer }[] = [];
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        if (req.url?.startsWith('/assets/')) {
          received.push({
            contentType: req.headers['content-type'],
            body: Buffer.concat(chunks),
          });
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          req.method === 'GET'
            ? JSON.stringify({ policy: brandedPolicy(policyShape) })
            : JSON.stringify({}),
        );
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;

    const init = await loadWithEnv({ ZITADEL_INTERNAL_URL: `http://127.0.0.1:${port}` });
    try {
      await init.ensureBranding('pat', { readAsset: fakeBytes });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }

    expect(received).toHaveLength(init.BRAND_ASSETS.length);
    const first = received[0]!;
    expect(first.contentType).toMatch(/^multipart\/form-data; boundary=.+/);
    const boundary = first.contentType!.split('boundary=')[1]!;
    const text = first.body.toString('binary');
    expect(text.startsWith(`--${boundary}\r\n`)).toBe(true);
    expect(text.endsWith(`\r\n--${boundary}--\r\n`)).toBe(true);
    expect(text).toContain(
      `content-disposition: form-data; name="file"; filename="${init.BRAND_ASSETS[0]!.file}"`,
    );
    expect(text).toContain('content-type: image/png');
    // The payload between the headers and the trailer is the file, unaltered.
    const start = first.body.indexOf(Buffer.from('\r\n\r\n')) + 4;
    const end = first.body.length - Buffer.byteLength(`\r\n--${boundary}--\r\n`);
    expect(first.body.subarray(start, end)).toEqual(fakeBytes(init.BRAND_ASSETS[0]!.file));
  });
});
