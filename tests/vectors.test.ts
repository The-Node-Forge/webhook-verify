import { verifyWebhook } from '../src/index.js';

// examples published in each provider's own documentation
describe('published test vectors', () => {
  it('github', () => {
    expect(() =>
      verifyWebhook('github', {
        payload: 'Hello, World!',
        secret: "It's a Secret to Everybody",
        headers: {
          'x-hub-signature-256':
            'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17',
        },
      }),
    ).not.toThrow();
  });

  it('square', () => {
    expect(() =>
      verifyWebhook('square', {
        payload: '{"hello":"world"}',
        secret: 'asdf1234',
        url: 'https://example.com/webhook',
        headers: {
          'x-square-hmacsha256-signature':
            '2kRE5qRU2tR+tBGlDwMEw2avJ7QM4ikPYD/PJ3bd9Og=',
        },
      }),
    ).not.toThrow();
  });

  it('svix / standard webhooks', () => {
    expect(() =>
      verifyWebhook('svix', {
        payload: '{"test": 2432232314}',
        secret: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
        now: 1614265330,
        headers: {
          'svix-id': 'msg_p5jXN8AQM9LWM0D4loKWxJek',
          'svix-timestamp': '1614265330',
          'svix-signature': 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
        },
      }),
    ).not.toThrow();
  });
});
