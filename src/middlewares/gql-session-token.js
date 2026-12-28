import axios from 'axios'
import errors from '@twreporter/errors'
import express from 'express' // eslint-disable-line
import crypto from 'crypto'
import jwt from 'jsonwebtoken'
import { sessionTokenKey } from '../constants'

/**
 * Soft-verify an access token from the Authorization header.
 * Returns true only for a present, valid Bearer JWT. Never throws.
 * @param {import('express').Request} req
 * @param {string} jwtSecret
 * @returns {boolean}
 */
function hasValidAccessToken(req, jwtSecret) {
  try {
    const bearer = req.header('Authorization') || ''
    const [, token] = bearer.match(/Bearer (.*)/) || []
    if (!token || !jwtSecret) {
      return false
    }
    jwt.verify(token, jwtSecret)
    return true
  } catch (err) {
    return false
  }
}

/**
 * Constant-time check of the shared internal key header.
 * @param {import('express').Request} req
 * @param {string} internalApiKey
 * @returns {boolean}
 */
function hasValidInternalKey(req, internalApiKey) {
  const presented = req.header('X-Internal-Api-Key') || ''
  if (!internalApiKey || !presented) {
    return false
  }
  const bufA = Buffer.from(presented)
  const bufB = Buffer.from(internalApiKey)
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB)
}

class IsrafelSessionTokenManager {
  /** @type {IsrafelSessionTokenManager} */
  static instance = null

  /**
   * @constructor
   */
  constructor(apiUrl = 'http://localhost:3000/api/graphql') {
    /** @type {string} */
    this.apiUrl = apiUrl
    /** @type {string} */
    this.sessionToken = ''
    /** @type {number} */
    this.sessionTokenIssueTimestamp = -1
  }

  // Sigleton
  static getInstance(apiUrl) {
    if (IsrafelSessionTokenManager.instance === null) {
      IsrafelSessionTokenManager.instance = new IsrafelSessionTokenManager(
        apiUrl
      )
    }
    return IsrafelSessionTokenManager.instance
  }

  /**
   *  @param {string} email
   *  @param {string} password
   *  @param {number} maxStale - Return stale session token if token's age is less than `maxStale` .unit is second.
   *  @return {Promise<string>} - session token
   */
  async getSessionToken(email, password, maxStale = 3600) {
    const now = Math.round(Date.now() / 1000)
    if (
      this.sessionToken &&
      now - this.sessionTokenIssueTimestamp <= maxStale
    ) {
      return this.sessionToken
    }

    const apiUrl = this.apiUrl
    const query = `
mutation {
  authenticateuserWithPassword(email: "${email}", password: "${password}") {
      ... on userAuthenticationWithPasswordSuccess {
        sessionToken
      }

      ... on userAuthenticationWithPasswordFailure {
        code
        message
      }
  }
}
    `

    try {
      const apiRes = await axios.post(apiUrl, {
        query,
      })

      const { data, errors: gqlErrors } = apiRes.data

      if (gqlErrors) {
        // Do not attach `gqlErrors`: the mutation above holds the
        // credentials, and GraphQL errors may quote the document.
        const annotatingError = errors.helpers.wrap(
          new Error('Errors occured while requesting Israfel GQL.'),
          'GraphQLError',
          'Errors returned in `authenticateuserWithPassword` mutation'
        )
        throw annotatingError
      }
      const { sessionToken, code, message } = data.authenticateuserWithPassword

      if (code) {
        const annotatingError = errors.helpers.wrap(
          new Error('Fail to pass Israfel authentication layer.'),
          'AuthenticationFailure',
          `Failure code: ${code}, message: ${message}`
        )
        throw annotatingError
      }

      if (sessionToken) {
        this.sessionToken = sessionToken
        this.sessionTokenIssueTimestamp = Math.round(Date.now() / 1000)
      }
      return this.sessionToken
    } catch (err) {
      // `annotateAxiosError` copies the request body (credentials included)
      // and the response into the error payload, which ends up in the logs.
      // Keep only the status or error code for request failures.
      const cause = err?.isAxiosError
        ? new Error(
            `Israfel login request failed: ${
              err.response?.status || err.code || 'unknown error'
            }`
          )
        : err
      throw errors.helpers.wrap(
        cause,
        'IsrafelSessionTokenManagerError',
        'Can not get access token successfully.'
      )
    }
  }
}

/**
 *  Create an express middleware to get session token from Israfel
 *  and set the token to `res.locals.israfelSessionToken`.
 *  @param {Object} opts
 *  @param {string} opts.apiUrl
 *  @param {Object} opts.headlessAccount
 *  @param {string} opts.headlessAccount.email
 *  @param {string} opts.headlessAccount.password
 *  @return {express.RequestHandler} express middleware
 */
export function createIsrafelSessionTokenMw({
  apiUrl,
  headlessAccount: { email, password },
  jwtSecret = '',
  internalApiKey = '',
  onlyWhenAuthenticated = false,
}) {
  const tokenManager = IsrafelSessionTokenManager.getInstance(apiUrl)
  return async (req, res, next) => {
    try {
      // When guarding the public member proxy, only attach the internal
      // headless-account session for requests that carry a valid access
      // token or the shared internal key (trusted server-side callers such
      // as the papermag order flow). Anonymous requests are forwarded
      // without it, so Israfel's own access control — not our privileged
      // account — decides what they may read.
      if (
        onlyWhenAuthenticated &&
        !hasValidAccessToken(req, jwtSecret) &&
        !hasValidInternalKey(req, internalApiKey)
      ) {
        next()
        return
      }
      const key = sessionTokenKey.member
      const sessionToken = await tokenManager.getSessionToken(email, password)
      res.locals[key] = sessionToken
    } catch (err) {
      const annotatingError = errors.helpers.wrap(
        err,
        'IsrafelSessionTokenMwError',
        `Error to get session token from GQL.`
      )
      next(annotatingError)
      return
    }

    next()
  }
}

const contentLoginMutation = `
mutation ($email: String!, $password: String!) {
  authenticateUserWithPassword(email: $email, password: $password) {
    ... on UserAuthenticationWithPasswordSuccess {
      sessionToken
    }
    ... on UserAuthenticationWithPasswordFailure {
      message
    }
  }
}
`

// The CMS locks an account after 5 failed logins from one IP within 15
// minutes. After the CMS rejects the credentials, stop trying for this long
// so a wrong password cannot lock the account (at most 4 tries per 15
// minutes from one instance; several instances sharing an IP add up).
const rejectedLoginCooldownMs = 5 * 60 * 1000

// Writes that arrive while a login is in flight wait for it, so a login
// that never answers must not hold them forever.
const defaultLoginTimeoutMs = 10 * 1000

/**
 * Build an error that carries only a message: no request config, so the
 * credentials never reach the logs.
 * @param {string} message
 * @param {string} name
 */
const contentLoginError = (message, name) =>
  errors.helpers.wrap(new Error(message), name, message)

class ContentGQLSessionTokenManager {
  /**
   * @param {string} apiUrl
   * @param {() => number} [now] - current time in milliseconds
   * @param {number} [loginTimeoutMs] - give up on a login after this long
   */
  constructor(apiUrl, now = Date.now, loginTimeoutMs = defaultLoginTimeoutMs) {
    /** @type {string} */
    this.apiUrl = apiUrl
    /** @type {() => number} */
    this.now = now
    /** @type {number} */
    this.loginTimeoutMs = loginTimeoutMs
    /** @type {string} */
    this.sessionToken = ''
    /** @type {number} */
    this.sessionTokenIssuedAt = -1
    /** @type {number} */
    this.rejectedUntil = -1
    /** @type {Promise<string>|null} */
    this.pendingLogin = null
  }

  /**
   *  @param {string} email
   *  @param {string} password
   *  @param {number} maxStale - Return the cached session token if its age is less than `maxStale` seconds.
   *  @return {Promise<string>} - session token
   */
  async getSessionToken(email, password, maxStale = 3600) {
    const now = this.now()
    if (
      this.sessionToken &&
      now - this.sessionTokenIssuedAt <= maxStale * 1000
    ) {
      return this.sessionToken
    }
    if (now < this.rejectedUntil) {
      throw contentLoginError(
        'Content GQL rejected the headless account recently; not retrying until the cool-down ends.',
        'AuthenticationCoolDown'
      )
    }
    // Writes that arrive together share one login request.
    if (!this.pendingLogin) {
      this.pendingLogin = this.login(email, password).finally(() => {
        this.pendingLogin = null
      })
    }
    return this.pendingLogin
  }

  /**
   *  @param {string} email
   *  @param {string} password
   *  @return {Promise<string>} - session token
   */
  async login(email, password) {
    let apiRes
    try {
      apiRes = await axios.post(
        this.apiUrl,
        { query: contentLoginMutation, variables: { email, password } },
        { timeout: this.loginTimeoutMs }
      )
    } catch (axiosErr) {
      // Do not annotate the axios error: its config carries the request
      // body, credentials included, into the logs. A transport failure, a
      // timeout or a 5xx does not count towards the CMS lockout, so no
      // cool-down here.
      throw contentLoginError(
        `Can not reach Content GQL to log in: ${
          axiosErr?.response?.status || axiosErr?.code || 'unknown error'
        }`,
        'ContentGQLSessionTokenManagerError'
      )
    }

    const { data, errors: gqlErrors } = apiRes.data || {}
    const result = data?.authenticateUserWithPassword
    if (gqlErrors || !result?.sessionToken) {
      this.rejectedUntil = this.now() + rejectedLoginCooldownMs
      throw contentLoginError(
        gqlErrors
          ? 'Errors returned in `authenticateUserWithPassword` mutation.'
          : `Fail to pass Content GQL authentication layer: ${
              result?.message || 'no session token returned'
            }`,
        'AuthenticationFailure'
      )
    }

    this.sessionToken = result.sessionToken
    this.sessionTokenIssuedAt = this.now()
    return this.sessionToken
  }
}

/**
 *  Create an express middleware that logs in to Content GQL with the
 *  headless account and sets the session token to
 *  `res.locals[sessionTokenKey.content]`, only for requests the GraphQL
 *  proxy's write gate admitted with the internal API key
 *  (`res.locals.isInternalWrite`). Every other request is left untouched,
 *  so public reads never see unpublished content.
 *  @param {Object} opts
 *  @param {string} opts.apiUrl
 *  @param {Object} opts.headlessAccount
 *  @param {string} opts.headlessAccount.email
 *  @param {string} opts.headlessAccount.password
 *  @param {() => number} [opts.now] - current time in milliseconds
 *  @param {number} [opts.loginTimeoutMs] - give up on a login after this long
 *  @return {express.RequestHandler} express middleware
 */
export function createContentGQLSessionTokenMw({
  apiUrl,
  headlessAccount: { email, password },
  now,
  loginTimeoutMs,
}) {
  const tokenManager = new ContentGQLSessionTokenManager(
    apiUrl,
    now,
    loginTimeoutMs
  )
  return async (req, res, next) => {
    if (!res.locals.isInternalWrite) {
      next()
      return
    }
    try {
      const sessionToken = await tokenManager.getSessionToken(email, password)
      res.locals[sessionTokenKey.content] = sessionToken
    } catch (err) {
      next(
        errors.helpers.wrap(
          err,
          'ContentGQLSessionTokenMwError',
          'Error to get session token from Content GQL.'
        )
      )
      return
    }
    next()
  }
}
