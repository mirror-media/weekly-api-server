import { statusCodes } from './constants'
// @ts-ignore `@twreporter/errors` does not have tyepscript definition file yet
import errors from '@twreporter/errors'
import crypto from 'crypto'
import express from 'express'
import { parse as parseGraphQL } from 'graphql'
import middlewareCreator from './middlewares'
import { createProxyMiddleware } from 'http-proxy-middleware'

/**
 *  This function creates a mini app.
 *  This mini app aims to handle requests' authorization and
 *  proxies requests to backed GraphQL API origin server.
 *
 *  @param {Object} opts
 *  @param {string} opts.jwtSecret
 *  @param {string} opts.proxyOrigin
 *  @param {'/content/graphql'|'/member/graphql'} opts.proxyPath
 *  @param {string} [opts.sessionTokenKey]
 *  @param {express.RequestHandler} [opts.sessionTokenMw] - runs after the
 *  write gate, before proxying; sets `res.locals[sessionTokenKey]`
 *  @returns {express.Router}
 */
/**
 * Decide whether a GraphQL request body contains a mutation operation,
 * using the same grammar the backend executes (graphql-js `parse`), so
 * lexer quirks (ignored commas/BOM, comments, block strings, multiple
 * operations selected via `operationName`) cannot produce a document that
 * reads as a query here but executes as a mutation upstream.
 * Unparseable input is treated as a mutation (fail closed) and left for
 * the backend to reject.
 * @param {unknown} query
 * @returns {boolean}
 */
function isMutation(query) {
  if (typeof query !== 'string') {
    return true
  }
  try {
    // maxTokens bounds the synchronous parse work an anonymous caller can
    // force onto the event loop; real operations are far below this.
    const document = parseGraphQL(query, { noLocation: true, maxTokens: 5000 })
    return document.definitions.some(
      (definition) =>
        definition.kind === 'OperationDefinition' &&
        definition.operation === 'mutation'
    )
  } catch (err) {
    return true
  }
}

/**
 * Re-send the body consumed by `express.json()` to the upstream request.
 * Unlike http-proxy-middleware's `fixRequestBody`, this does not re-check
 * the Content-Type header (whose case-insensitive variants express parses
 * but `fixRequestBody` misses, leaving the upstream waiting for a body),
 * and it normalizes the framing headers so chunked requests are not
 * forwarded with both Transfer-Encoding and Content-Length.
 * @param {import('http').ClientRequest} proxyReq
 * @param {import('express').Request} req
 */
function replayParsedBody(proxyReq, req) {
  // `_body` is set by body-parser once it has consumed the stream.
  // @ts-ignore express sets this flag at runtime
  if (!req._body || req.body === undefined) {
    return
  }
  // The member gate leaves the document it checked: send that, not the
  // original body, so the backend executes exactly what the gate saw.
  // @ts-ignore set by the member gate
  const body = req.gatedGraphQLBody || JSON.stringify(req.body)
  proxyReq.removeHeader('Transfer-Encoding')
  proxyReq.removeHeader('Content-Encoding')
  proxyReq.setHeader('Content-Type', 'application/json')
  proxyReq.setHeader('Content-Length', Buffer.byteLength(body))
  proxyReq.write(body)
}

/**
 * Constant-time string comparison that never throws on length mismatch.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a))
  const bufB = Buffer.from(String(b))
  if (bufA.length !== bufB.length) {
    return false
  }
  return crypto.timingSafeEqual(bufA, bufB)
}

export function createGraphQLProxy({
  jwtSecret,
  proxyOrigin,
  proxyPath,
  sessionTokenKey,
  sessionTokenMw,
  bypassAuthorization = false,
  internalApiKey = '',
  allowAuthenticatedMutations = false,
}) {
  // create express mini app
  const router = express.Router()

  // enable pre-flight request
  router.options(proxyPath)

  const verifyAccessToken = middlewareCreator.verifyAccessToken({
    jwtSecret,
  })

  router.post(
    proxyPath,

    // Express does not parse request bodies by itself; the mutation gate
    // below needs `req.body.query`. The consumed stream is replayed to the
    // upstream by `replayParsedBody` in `onProxyReq`. Real traffic includes
    // weekly-external batch writes well over 100kb (upstream Lilith accepts
    // up to 500mb); parse cost is already bounded by `maxTokens`, so 1mb
    // only guards against pathological payloads.
    express.json({ limit: '1mb' }),

    // verify access token if needed
    /** @type {express.RequestHandler} */
    (req, res, next) => {
      // Skip verification when bypass flag is enabled
      if (!bypassAuthorization && req.header('Authorization')) {
        verifyAccessToken(req, res, next)
        return
      }

      // Otherwise, we skip authorization.
      // get to next middleware
      next()
    },

    // Reject writes from the public internet. A GraphQL mutation is allowed
    // only when the caller is (a) an authenticated user on a proxy that opts
    // in via `allowAuthenticatedMutations` (the member proxy, where Israfel's
    // own ACL still applies), or (b) an internal writer presenting the shared
    // key. Read-only queries are always allowed. Without this gate the
    // backend CMS (gql strategy) applies no write access control, so anyone
    // could create/update/delete.
    /** @type {express.RequestHandler} */
    (req, res, next) => {
      if (!isMutation(req?.body?.query)) {
        next()
        return
      }
      // Only the member proxy may accept end-user tokens for writes;
      // /access-token signs a token for any Firebase login, which must not
      // grant CMS (content) write access.
      if (allowAuthenticatedMutations && res?.locals?.auth) {
        next()
        return
      }
      const presentedKey = req.header('X-Internal-Api-Key') || ''
      if (
        internalApiKey &&
        presentedKey &&
        timingSafeEqualStr(presentedKey, internalApiKey)
      ) {
        // Read by `sessionTokenMw`: only writes admitted by the internal
        // key may carry the CMS headless-account session.
        res.locals.isInternalWrite = true
        next()
        return
      }
      res.status(statusCodes.unauthorized).send({
        status: 'error',
        error: 'Mutations require authentication or a valid internal API key.',
      })
    },

    // attach a backend session when the caller supplied one
    /** @type {express.RequestHandler} */
    (req, res, next) => {
      if (sessionTokenMw) {
        sessionTokenMw(req, res, next)
        return
      }
      next()
    },

    // proxy request to API GraphQL endpoint
    createProxyMiddleware({
      target: proxyOrigin,
      changeOrigin: true,
      pathRewrite: {
        [proxyPath]: '/api/graphql',
      },
      // add `X-Access-Token-Scope` custom header.
      // The api servers use this custom header to implement access control mechanism.
      onProxyReq: (proxyReq, req, res) => {
        // @ts-ignore `res.locals` is not defined in 'http-proxy-middleware' pkg,
        // but it does exist in 'express' res object.
        let scope = res?.locals?.auth?.decodedAccessToken?.scope || ''

        // When bypass is enabled, grant full content scope to all requests
        if (bypassAuthorization) {
          scope = 'read:posts read:member-posts:all'
        }

        proxyReq.setHeader('X-Access-Token-Scope', scope)

        // The internal key is only meaningful to this proxy: never forward
        // it, so it cannot end up in upstream logs or error payloads.
        proxyReq.removeHeader('X-Internal-Api-Key')

        // Only requests that actually obtained a session carry it; others
        // keep their own headers instead of `keystonejs-session=undefined`.
        const sessionToken = sessionTokenKey && res.locals[sessionTokenKey]
        if (sessionToken) {
          // remove Authorization header to prevent authenication fail on gql side
          proxyReq.removeHeader('Authorization')
          proxyReq.setHeader('Cookie', `keystonejs-session=${sessionToken}`)
        }

        console.log(
          JSON.stringify({
            severity: 'DEBUG',
            message:
              'proxy to backed API origin server: ' +
              proxyOrigin +
              proxyReq.path,
            ...res?.locals?.globalLogFields,
          })
        )

        // express.json() consumed the request stream: re-send the parsed
        // body. Must run after every setHeader above — it writes the body,
        // which flushes the headers.
        replayParsedBody(proxyReq, req)
      },
      onError: (
        err,
        req,
        res,
        /* eslint-disable-line no-unused-vars */ target
      ) => {
        const annotatingError = errors.helpers.wrap(
          err,
          'ProxyError',
          `Error occurs while proxying request to API origin server: ${proxyOrigin}` +
            err.message
        )

        console.log(
          JSON.stringify({
            severity: 'ERROR',
            message: errors.helpers.printAll(annotatingError, {
              withStack: true,
              withPayload: true,
            }),
            ...res?.locals?.globalLogFields,
          })
        )

        res.status(statusCodes.internalServerError).send({
          status: 'error',
          error: annotatingError.message,
        })
      },
    })
  )

  router.use(
    /**
     * Mini app level error handler
     * @type {express.ErrorRequestHandler}
     */
    (err, req, res, next) => {
      // body-parser errors carry `status`/`type`: oversized payloads and
      // malformed JSON are client errors, not server errors.
      if (err.type === 'entity.too.large') {
        res.status(statusCodes.payloadTooLarge).send({
          status: 'error',
          error: 'Request body exceeds the allowed size.',
        })
        return
      }
      if (typeof err.type === 'string' && err.type.startsWith('entity.')) {
        res.status(statusCodes.badRequest).send({
          status: 'error',
          error: 'Request body is not valid JSON.',
        })
        return
      }

      switch (err.name) {
        case 'AuthError': {
          console.log(
            JSON.stringify({
              severity: 'NOTICE',
              message: 'Authorization token is invalid.' + err.message,
              ...res.locals.globalLogFields,
            })
          )
          res.status(statusCodes.unauthorized).send({
            status: 'fail',
            data: err.message + ' Authorization token is invalid.',
          })
          return
        }
        default: {
          // Let application level error handle to deal with the error
          next(err)
          return
        }
      }
    }
  )

  return router
}
