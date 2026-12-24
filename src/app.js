import { statusCodes } from './constants'
import cors from 'cors'
// @ts-ignore `@twreporter/errors` does not have tyepscript definition file yet
import errors from '@twreporter/errors'
import express from 'express'
import middlewareCreator from './middlewares'
import { createGcsProxy } from './gcs-proxy-mini-app'
import { createGraphQLProxy } from './gql-proxy-mini-app'
import { createYoutubeProxy } from './youtube-proxy-mini-app'
import { sessionTokenKey } from './constants'

/**
 *  This function creates an express application.
 *  This application aims to handle requests' authentication and authorization by
 *
 *  1. providing `/access-token` route, which will response access token
 *  if the request contains valid firebase ID token, and that firebase token
 *  refers to a valid member in our Israfel member system.
 *
 *  2. creating Weekly and Israfel mini apps. Each of the mini apps handles
 *  the requests authorization and proxy them to the backed API origin server.
 *
 *  @param {Object} opts
 *  @param {string} opts.gcpProjectId
 *  @param {string} opts.firebaseProjectId
 *  @param {boolean} [opts.checkRevokedIdToken]
 *  @param {string} opts.jwtSecret
 *  @param {number} opts.jwtLifeTime
 *  @param {string} opts.weeklyProxyOrigin
 *  @param {string} opts.israfelProxyOrigin
 *  @param {string} opts.gcsProxyOrigin
 *  @param {string} opts.youtubeProxyOrigin
 *  @param {string[]|'*'} [opts.corsAllowOrigin=[]]
 *  @param {Object} opts.israfelHeadlessAccount
 *  @param {string} opts.israfelHeadlessAccount.email
 *  @param {string} opts.israfelHeadlessAccount.password
 *  @param {Object} opts.contentGQLHeadlessAccount
 *  @param {string} opts.contentGQLHeadlessAccount.email
 *  @param {string} opts.contentGQLHeadlessAccount.password
 *  @returns {express.Application}
 */
export function createApp({
  gcpProjectId,
  firebaseProjectId,
  checkRevokedIdToken = false,
  jwtSecret,
  jwtLifeTime,
  weeklyProxyOrigin,
  israfelProxyOrigin,
  gcsProxyOrigin,
  corsAllowOrigin = [],
  youtubeProxyOrigin,
  israfelHeadlessAccount,
  contentGQLHeadlessAccount,
  bypassAuthorization = false,
  internalApiKey = '',
}) {
  // create express app
  const app = express()

  const corsOpts = {
    origin: corsAllowOrigin,
  }

  // common middlewares for every request
  // 1. log requests
  // 2. handle cors requests
  app.use(middlewareCreator.createLoggerMw(gcpProjectId), cors(corsOpts))

  // enable pre-flight request
  app.options('/access-token')

  // api route for granting access token
  app.post(
    '/access-token',
    middlewareCreator.verifyIdTokenByFirebaseAdmin({
      firebaseProjectId,
      checkRevoked: checkRevokedIdToken,
    }), // check authentication
    middlewareCreator.signAccessTokenForInternalColleague({
      jwtSecret,
      jwtLifeTime,
    }),
    /** @type {express.RequestHandler} */
    (req, res, next) => {
      const payload = res.locals.accessTokenPayload
      // return response if jwt token is generated successfully
      if (payload) {
        res.status(statusCodes.ok).send({
          status: 'success',
          data: payload,
        })
        return
      }
      // otherwise, call next middlewares
      return next()
    },
    middlewareCreator.createIsrafelSessionTokenMw({
      apiUrl: israfelProxyOrigin + '/api/graphql',
      headlessAccount: israfelHeadlessAccount,
    }),
    middlewareCreator.queryMemberInfo({
      apiUrl: israfelProxyOrigin + '/api/graphql',
      sessionTokenKey: sessionTokenKey.member,
    }), // query member access permission
    middlewareCreator.signAccessToken({ jwtSecret, jwtLifeTime }), // sign access token according to member permission
    /** @type {express.RequestHandler} */
    (req, res) => {
      const payload = res.locals.accessTokenPayload
      res.status(statusCodes.ok).send({
        status: 'success',
        data: payload,
      })
    },
    /**
     * Route level error handler
     * @type {express.ErrorRequestHandler}
     */
    (err, req, res, next) => {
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
        case 'SignJWTError':
        case 'MemberInfoError': {
          console.log(
            JSON.stringify({
              severity: 'ERROR',
              message: errors.helpers.printAll(err, {
                withStack: true,
                withPayload: true,
              }),
              ...res.locals.globalLogFields,
            })
          )
          res.status(statusCodes.internalServerError).send({
            status: 'error',
            error: err.message,
          })
          return
        }
        default: {
          next(err)
          return
        }
      }
    }
  )

  // mini app: weekly GraphQL API
  app.use(
    createGraphQLProxy({
      jwtSecret,
      proxyOrigin: weeklyProxyOrigin,
      proxyPath: '/content/graphql',
      // Internal writers (data-services) present the internal key; their
      // writes reach Content GQL logged in as the headless account instead
      // of anonymously. Reads and public requests never get this session.
      sessionTokenKey: sessionTokenKey.content,
      sessionTokenMw: middlewareCreator.createContentGQLSessionTokenMw({
        apiUrl: weeklyProxyOrigin + '/api/graphql',
        headlessAccount: contentGQLHeadlessAccount,
      }),
      bypassAuthorization,
      internalApiKey,
    })
  )

  // The order of next three middlewares
  // should not be changed.
  // The gate decides whether a request reaches Member GQL at all.
  // We need to get session token before proxying requests to Member GQL.
  app.use(
    '/member/graphql',
    middlewareCreator.createMemberGqlGate({ jwtSecret, internalApiKey })
  )
  app.use(
    '/member/graphql',
    middlewareCreator.createIsrafelSessionTokenMw({
      apiUrl: israfelProxyOrigin + '/api/graphql',
      headlessAccount: israfelHeadlessAccount,
      jwtSecret,
      internalApiKey,
      onlyWhenAuthenticated: true,
    })
  )

  // mini app: isafel GraphQL API
  app.use(
    createGraphQLProxy({
      jwtSecret,
      proxyOrigin: israfelProxyOrigin,
      proxyPath: '/member/graphql',
      sessionTokenKey: sessionTokenKey.member,
      bypassAuthorization,
      internalApiKey,
      allowAuthenticatedMutations: true,
    })
  )

  // Deprecated API, don't use it anymore
  // mini app: GCS proxy
  app.use(
    createGcsProxy({
      proxyOrigin: gcsProxyOrigin,
    })
  )

  // mini app: youtube proxy
  app.use(
    createYoutubeProxy({
      proxyOrigin: youtubeProxyOrigin,
    })
  )

  app.use(
    /**
     *  Application level error handler
     *  error handler
     *  @type {express.ErrorRequestHandler}
     */
    (err, req, res, /* eslint-disable-line no-unused-vars */ next) => {
      const annotatingError = errors.helpers.wrap(
        err,
        'UnknownError',
        'Express error handler catches an unknown error'
      )

      const entry = Object.assign(
        {
          severity: 'ERROR',
          // All exceptions that include a stack trace will be
          // integrated with Error Reporting.
          // See https://cloud.google.com/run/docs/error-reporting
          message: errors.helpers.printAll(
            annotatingError,
            {
              withStack: true,
              withPayload: true,
            },
            0,
            0
          ),
        },
        res.locals.globalLogFields
      )
      console.error(JSON.stringify(entry))
      res.status(statusCodes.internalServerError).send({
        status: 'error',
        error: annotatingError.error,
      })
    }
  )

  return app
}
