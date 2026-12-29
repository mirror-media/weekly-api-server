// Run: yarn babel-node test/content-gql-session.test.js
// Starts the real express app against a local stub upstream. No network
// request leaves this machine.
import assert from 'node:assert/strict'
import http from 'node:http'
import { after, before, beforeEach, describe, it } from 'node:test'
import jwt from 'jsonwebtoken'
import { createApp } from '../src/app'
import { createContentGQLSessionTokenMw } from '../src/middlewares/gql-session-token'
import { queryMemberInfo } from '../src/middlewares/member-info'
import errors from '@twreporter/errors'

const jwtSecret = 'test-secret'
const internalApiKey = 'test-internal-key'
// A quote and a backslash would break a login document built by string
// concatenation; they must travel safely as GraphQL variables.
const password = 'Pw-"sec\\ret-PWMARK9f3a'
// Logs are JSON, which escapes the quote and backslash above; search for
// this plain part instead so an escaped password is still found.
const passwordMarker = 'PWMARK9f3a'
const email = 'headless@example.test'
const israfelPasswordMarker = 'IPWMARK77b2'
const israfelPassword = `ip-${israfelPasswordMarker}`
const contentSessionToken = 'content-session-7c1e'
const memberToken = jwt.sign(
  { sub: 'mirror-weekly|uid-1', scope: 'read:posts', email: 'm@example.test' },
  jwtSecret,
  { expiresIn: 600 }
)

const mutation = 'mutation { updatePost(where: { id: "1" }, data: {}) { id } }'
const query = '{ posts { id } }'

const state = {
  contentLoginMode: 'ok',
  israfelLoginMode: 'ok',
  loginDelayMs: 0,
  memberInfoMode: 'ok',
}
const contentLogins = []
const israfelLogins = []
const received = []
let upstream
let origin
let closedOrigin

const listen = (handler) =>
  new Promise((resolve) => {
    const s = http
      .createServer(handler)
      .listen(0, '127.0.0.1', () => resolve(s))
  })

function answerContentLogin(res) {
  switch (state.contentLoginMode) {
    case 'reject':
      res.end(
        JSON.stringify({
          data: {
            authenticateUserWithPassword: { message: 'Authentication failed.' },
          },
        })
      )
      return
    case 'gqlerror':
      res.end(JSON.stringify({ errors: [{ message: 'login exploded' }] }))
      return
    case 'http500':
      res.statusCode = 500
      res.end(JSON.stringify({ errors: [{ message: 'upstream down' }] }))
      return
    default:
      res.end(
        JSON.stringify({
          data: {
            authenticateUserWithPassword: { sessionToken: contentSessionToken },
          },
        })
      )
  }
}

before(async () => {
  upstream = await listen((req, res) => {
    let raw = ''
    req.on('data', (chunk) => (raw += chunk))
    req.on('end', () => {
      res.setHeader('Content-Type', 'application/json')
      if (raw.includes('authenticateUserWithPassword')) {
        contentLogins.push(JSON.parse(raw))
        setTimeout(() => answerContentLogin(res), state.loginDelayMs)
        return
      }
      if (raw.includes('authenticateuserWithPassword')) {
        israfelLogins.push(JSON.parse(raw))
        if (state.israfelLoginMode === 'gqlerror') {
          // GraphQL syntax errors can quote the document, which holds the
          // concatenated credentials.
          res.end(
            JSON.stringify({
              errors: [{ message: `Syntax Error near "${israfelPassword}"` }],
            })
          )
          return
        }
        if (state.israfelLoginMode === 'http500') {
          res.statusCode = 500
          res.end(JSON.stringify({ errors: [{ message: 'israfel down' }] }))
          return
        }
        if (state.israfelLoginMode === 'reject') {
          res.end(
            JSON.stringify({
              data: {
                authenticateuserWithPassword: {
                  code: 'FAILURE',
                  message: 'Authentication failed.',
                },
              },
            })
          )
          return
        }
        res.end(
          JSON.stringify({
            data: { authenticateuserWithPassword: { sessionToken: 'member' } },
          })
        )
        return
      }
      if (state.memberInfoMode === 'http500' && raw.includes('members(')) {
        res.statusCode = 500
        res.end(JSON.stringify({ errors: [{ message: 'israfel down' }] }))
        return
      }
      received.push({ headers: req.headers, url: req.url, raw })
      res.end(JSON.stringify({ data: { stub: true } }))
    })
  })
  origin = `http://127.0.0.1:${upstream.address().port}`
  // A port that refuses connections: bind, read the port, close.
  const closed = await listen(() => {})
  closedOrigin = `http://127.0.0.1:${closed.address().port}`
  await new Promise((resolve) => closed.close(resolve))
})

after(() => upstream.close())

beforeEach(() => {
  state.contentLoginMode = 'ok'
  state.israfelLoginMode = 'ok'
  state.loginDelayMs = 0
  state.memberInfoMode = 'ok'
  contentLogins.length = 0
  israfelLogins.length = 0
  received.length = 0
})

/**
 * Each stack gets its own express app, so the content login cache starts
 * empty and one scenario cannot leak a cached token into another.
 */
async function startStack({ weeklyOrigin = origin } = {}) {
  const app = createApp({
    gcpProjectId: 'test',
    firebaseProjectId: 'test',
    jwtSecret,
    jwtLifeTime: 3600,
    weeklyProxyOrigin: weeklyOrigin,
    israfelProxyOrigin: origin,
    gcsProxyOrigin: origin,
    youtubeProxyOrigin: origin,
    corsAllowOrigin: '*',
    israfelHeadlessAccount: {
      email: 'israfel@example.test',
      password: israfelPassword,
    },
    contentGQLHeadlessAccount: { email, password },
    bypassAuthorization: false,
    internalApiKey,
  })
  const server = await listen(app)
  const base = `http://127.0.0.1:${server.address().port}`
  const post = (body, headers = {}, path = '/content/graphql') =>
    fetch(base + path, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body),
    })
  return { post, close: () => server.close() }
}

/** Collect everything the app writes to the console while `fn` runs. */
async function captureConsole(fn) {
  const lines = []
  const original = { log: console.log, error: console.error }
  console.log = (...args) => lines.push(args.join(' '))
  console.error = (...args) => lines.push(args.join(' '))
  try {
    await fn()
  } finally {
    console.log = original.log
    console.error = original.error
  }
  return lines.join('\n')
}

const asInternal = { 'x-internal-api-key': internalApiKey }
const asMember = { authorization: `Bearer ${memberToken}` }

describe('content proxy: who gets the CMS login', () => {
  let stack
  before(async () => (stack = await startStack()))
  after(() => stack.close())

  it('AC-1 forwards an anonymous query without a session cookie', async () => {
    const res = await stack.post({ query })
    assert.equal(res.status, 200)
    assert.equal(received.length, 1)
    assert.equal(received[0].headers.cookie, undefined)
    assert.equal(contentLogins.length, 0)
  })

  it('AC-1 keeps a valid member Authorization on a query, no cookie', async () => {
    const res = await stack.post({ query }, asMember)
    assert.equal(res.status, 200)
    assert.equal(received[0].headers.cookie, undefined)
    assert.equal(received[0].headers.authorization, asMember.authorization)
    assert.equal(contentLogins.length, 0)
  })

  it('AC-2 does not log in for a query that carries the internal key', async () => {
    const res = await stack.post({ query }, asInternal)
    assert.equal(res.status, 200)
    assert.equal(received[0].headers.cookie, undefined)
    assert.equal(contentLogins.length, 0)
  })

  it('AC-3 rejects a mutation without the key, no login', async () => {
    const res = await stack.post({ query: mutation })
    assert.equal(res.status, 401)
    assert.equal(received.length, 0)
    assert.equal(contentLogins.length, 0)
  })

  it('AC-3 rejects a mutation with a wrong key, no login', async () => {
    const res = await stack.post(
      { query: mutation },
      { 'x-internal-api-key': 'wrong-key-value' }
    )
    assert.equal(res.status, 401)
    assert.equal(received.length, 0)
    assert.equal(contentLogins.length, 0)
  })

  it('AC-3b rejects a member-token mutation without the key, no login', async () => {
    const res = await stack.post({ query: mutation }, asMember)
    assert.equal(res.status, 401)
    assert.equal(received.length, 0)
    assert.equal(contentLogins.length, 0)
  })

  it('AC-4 forwards a keyed mutation with the CMS session only', async () => {
    const res = await stack.post(
      { query: mutation },
      { ...asInternal, cookie: 'keystonejs-session=client-supplied' }
    )
    assert.equal(res.status, 200)
    assert.equal(received.length, 1)
    const seen = received[0].headers
    assert.equal(seen.cookie, `keystonejs-session=${contentSessionToken}`)
    assert.equal(seen['x-internal-api-key'], undefined)
    assert.equal(seen.authorization, undefined)
  })

  it('AC-5 reuses the session for the next write', async () => {
    const res = await stack.post({ query: mutation }, asInternal)
    assert.equal(res.status, 200)
    // The previous test already logged in on this stack.
    assert.equal(contentLogins.length, 0)
    assert.equal(
      received[0].headers.cookie,
      `keystonejs-session=${contentSessionToken}`
    )
  })
})

describe('content login request', () => {
  it('AC-8 sends the credentials as GraphQL variables', async () => {
    const stack = await startStack()
    try {
      const res = await stack.post({ query: mutation }, asInternal)
      assert.equal(res.status, 200)
      assert.equal(contentLogins.length, 1)
      const login = contentLogins[0]
      assert.deepEqual(login.variables, { email, password })
      assert.ok(!login.query.includes(password), 'password inside query text')
      assert.ok(!login.query.includes(email), 'email inside query text')
    } finally {
      stack.close()
    }
  })

  it('AC-6 shares one login among concurrent writes', async () => {
    const stack = await startStack()
    state.loginDelayMs = 50
    try {
      const results = await Promise.all(
        Array.from({ length: 5 }, () =>
          stack.post({ query: mutation }, asInternal)
        )
      )
      assert.deepEqual(
        results.map((r) => r.status),
        [200, 200, 200, 200, 200]
      )
      assert.equal(contentLogins.length, 1)
    } finally {
      stack.close()
    }
  })
})

describe('content login failures', () => {
  it('AC-7 answers 500 on rejected credentials, keeps serving, cools down', async () => {
    const stack = await startStack()
    state.contentLoginMode = 'reject'
    try {
      const logs = await captureConsole(async () => {
        const first = await stack.post({ query: mutation }, asInternal)
        assert.equal(first.status, 500)
        const body = await first.text()
        assert.ok(!body.includes(passwordMarker), 'password in response')
        // still serving
        const read = await stack.post({ query })
        assert.equal(read.status, 200)
        // cooling down: the next write fails without another login
        const second = await stack.post({ query: mutation }, asInternal)
        assert.equal(second.status, 500)
      })
      assert.equal(contentLogins.length, 1)
      assert.equal(received.filter((r) => r.raw.includes('mutation')).length, 0)
      assert.ok(!logs.includes(passwordMarker), 'password in logs')
    } finally {
      stack.close()
    }
  })

  it('AC-7 cools down after GraphQL errors on login', async () => {
    const stack = await startStack()
    state.contentLoginMode = 'gqlerror'
    try {
      const logs = await captureConsole(async () => {
        assert.equal(
          (await stack.post({ query: mutation }, asInternal)).status,
          500
        )
        assert.equal(
          (await stack.post({ query: mutation }, asInternal)).status,
          500
        )
      })
      assert.equal(contentLogins.length, 1)
      assert.ok(!logs.includes(passwordMarker), 'password in logs')
    } finally {
      stack.close()
    }
  })

  it('AC-7b/7c an HTTP 500 login fails without leaking and is retried', async () => {
    const stack = await startStack()
    state.contentLoginMode = 'http500'
    try {
      const logs = await captureConsole(async () => {
        const res = await stack.post({ query: mutation }, asInternal)
        assert.equal(res.status, 500)
        assert.ok(
          !(await res.text()).includes(passwordMarker),
          'password in response'
        )
      })
      assert.ok(!logs.includes(passwordMarker), 'password in logs')
      assert.ok(!logs.includes(contentSessionToken), 'session token in logs')
      // transient failure: no cool-down, the next write logs in again
      state.contentLoginMode = 'ok'
      const retry = await stack.post({ query: mutation }, asInternal)
      assert.equal(retry.status, 200)
      assert.equal(contentLogins.length, 2)
    } finally {
      stack.close()
    }
  })

  it('AC-7b a refused login connection fails without leaking', async () => {
    const stack = await startStack({ weeklyOrigin: closedOrigin })
    try {
      const logs = await captureConsole(async () => {
        const res = await stack.post({ query: mutation }, asInternal)
        assert.equal(res.status, 500)
        assert.ok(
          !(await res.text()).includes(passwordMarker),
          'password in response'
        )
      })
      assert.ok(!logs.includes(passwordMarker), 'password in logs')
    } finally {
      stack.close()
    }
  })
})

describe('content login cool-down expiry', () => {
  it('AC-7d logs in again once the cool-down has passed', async () => {
    let clock = 1_000_000
    const mw = createContentGQLSessionTokenMw({
      apiUrl: origin + '/api/graphql',
      headlessAccount: { email, password },
      now: () => clock,
    })
    const run = () =>
      new Promise((resolve) => {
        const res = { locals: { isInternalWrite: true } }
        mw({}, res, (err) => resolve({ err, res }))
      })
    state.contentLoginMode = 'reject'
    await captureConsole(async () => assert.ok((await run()).err))
    assert.equal(contentLogins.length, 1)
    clock += 4 * 60 * 1000
    assert.ok((await run()).err, 'still cooling down')
    assert.equal(contentLogins.length, 1)
    clock += 2 * 60 * 1000
    state.contentLoginMode = 'ok'
    const { err, res } = await run()
    assert.equal(err, undefined)
    assert.equal(res.locals.contentGQLSessionToken, contentSessionToken)
    assert.equal(contentLogins.length, 2)
  })

  it('gives up on a login that does not answer, then logs in again', async () => {
    const mw = createContentGQLSessionTokenMw({
      apiUrl: origin + '/api/graphql',
      headlessAccount: { email, password },
      loginTimeoutMs: 100,
    })
    const run = () =>
      new Promise((resolve) => {
        const res = { locals: { isInternalWrite: true } }
        mw({}, res, (err) => resolve({ err, res }))
      })
    state.loginDelayMs = 1000
    const started = Date.now()
    const logs = await captureConsole(async () => {
      const { err } = await run()
      assert.ok(err, 'a hung login must fail')
      console.error(
        errors.helpers.printAll(err, { withStack: false, withPayload: true })
      )
    })
    assert.ok(Date.now() - started < 900, 'did not wait for the hung login')
    assert.ok(!logs.includes(passwordMarker), 'password in logs')
    // a timeout is transient: no cool-down, the next write logs in again
    state.loginDelayMs = 0
    const { err, res } = await run()
    assert.equal(err, undefined)
    assert.equal(res.locals.contentGQLSessionToken, contentSessionToken)
    assert.equal(contentLogins.length, 2)
  })

  it('does nothing for requests the gate did not mark as internal writes', async () => {
    const mw = createContentGQLSessionTokenMw({
      apiUrl: origin + '/api/graphql',
      headlessAccount: { email, password },
    })
    const res = { locals: {} }
    const err = await new Promise((resolve) => mw({}, res, resolve))
    assert.equal(err, undefined)
    assert.equal(res.locals.contentGQLSessionToken, undefined)
    assert.equal(contentLogins.length, 0)
  })
})

describe('member proxy when the Israfel login fails', () => {
  it('AC-9b answers a single 500 and does not forward', async () => {
    const stack = await startStack()
    state.israfelLoginMode = 'reject'
    try {
      let res
      await captureConsole(async () => {
        res = await stack.post(
          { query: '{ member(where: { firebaseId: "uid-1" }) { id } }' },
          asMember,
          '/member/graphql'
        )
        // give a second, erroneous continuation time to reach the upstream
        await new Promise((resolve) => setTimeout(resolve, 50))
      })
      assert.equal(res.status, 500)
      assert.equal(israfelLogins.length, 1)
      assert.equal(received.length, 0, 'request reached the upstream')
    } finally {
      stack.close()
    }
  })

  it('does not log the Israfel password when its login fails with HTTP 500', async () => {
    const stack = await startStack()
    state.israfelLoginMode = 'http500'
    try {
      let res
      const logs = await captureConsole(async () => {
        res = await stack.post(
          { query: '{ member(where: { firebaseId: "uid-1" }) { id } }' },
          asMember,
          '/member/graphql'
        )
      })
      assert.equal(res.status, 500)
      assert.equal(israfelLogins.length, 1)
      assert.ok(
        !(await res.text()).includes(israfelPasswordMarker),
        'Israfel password in response'
      )
      assert.ok(
        !logs.includes(israfelPasswordMarker),
        'Israfel password in logs'
      )
      assert.ok(logs.includes('500'), 'status code kept in logs')
    } finally {
      stack.close()
    }
  })

  it('does not log Israfel GraphQL errors that may quote the password', async () => {
    const stack = await startStack()
    state.israfelLoginMode = 'gqlerror'
    try {
      let res
      const logs = await captureConsole(async () => {
        res = await stack.post(
          { query: '{ member(where: { firebaseId: "uid-1" }) { id } }' },
          asMember,
          '/member/graphql'
        )
      })
      assert.equal(res.status, 500)
      assert.ok(
        !(await res.text()).includes(israfelPasswordMarker),
        'Israfel password in response'
      )
      assert.ok(
        !logs.includes(israfelPasswordMarker),
        'Israfel password in logs'
      )
    } finally {
      stack.close()
    }
  })
})

describe('member info lookup failures', () => {
  const israfelSession = 'israfel-session-SESSMARK41'
  const lookupError = (apiUrl) => {
    const lookup = queryMemberInfo({
      apiUrl,
      sessionTokenKey: 'israfelSessionToken',
    })
    const res = {
      locals: {
        israfelSessionToken: israfelSession,
        auth: { decodedIdToken: { uid: 'uid-1' } },
      },
    }
    return new Promise((resolve) => lookup({}, res, resolve))
  }
  const printed = (err) =>
    errors.helpers.printAll(err, { withStack: true, withPayload: true })

  it('does not log the Israfel session token when the lookup gets HTTP 500', async () => {
    state.memberInfoMode = 'http500'
    const err = await lookupError(origin + '/api/graphql')
    assert.ok(err, 'lookup should fail')
    assert.ok(!printed(err).includes('SESSMARK41'), 'session token in logs')
    assert.ok(printed(err).includes('500'), 'status code kept in logs')
  })

  it('does not log the Israfel session token when the lookup cannot connect', async () => {
    const err = await lookupError(closedOrigin + '/api/graphql')
    assert.ok(err, 'lookup should fail')
    assert.ok(!printed(err).includes('SESSMARK41'), 'session token in logs')
  })
})
