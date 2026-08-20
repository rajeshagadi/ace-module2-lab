/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isInputSafe (input: string): boolean {
  let isJson = false
  try {
    JSON.parse(input)
    isJson = true
  } catch (e) {}

  const lowercaseInput = input.toLowerCase()

  const forbiddenKeywords = [
    'constructor',
    'prototype',
    '__proto__',
    'getprototypeof',
    'getownproperty',
    'defineproperty',
    'defineproperties',
    'reflect',
    'proxy',
    'process',
    'require',
    'global',
    'exec',
    'spawn',
    'char',
    'fromcode',
    'codepoint',
    'import',
    'module',
    'mainmodule',
    'child_process',
    'buffer',
    'fs',
    'path',
    'os',
    'http',
    'https',
    'net',
    'arguments',
    'caller',
    'callee',
    '__definegetter__',
    '__definesetter__',
    '__lookupgetter__',
    '__lookupsetter__'
  ]

  for (const keyword of forbiddenKeywords) {
    if (lowercaseInput.includes(keyword)) {
      return false
    }
  }

  // Check for Function/Object/Array/String/Number/Boolean constructors (case sensitive)
  if (/\bFunction\b/.test(input) || /\bObject\b/.test(input) || /\bArray\b/.test(input) || /\bString\b/.test(input) || /\bNumber\b/.test(input) || /\bBoolean\b/.test(input)) {
    return false
  }

  // Check for eval as a separate word (to avoid matching safeEval)
  if (/\beval\b/i.test(input)) {
    return false
  }

  if (!isJson) {
    // Block brackets [ ]
    if (input.includes('[') || input.includes(']')) {
      return false
    }
    // Block backslash \
    if (input.includes('\\')) {
      return false
    }
    // Block backtick `
    if (input.includes('`')) {
      return false
    }
    // Block dollar sign $
    if (input.includes('$')) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (!isInputSafe(orderLinesData)) {
        next(new Error('Blocked dangerous input'))
        return
      }
      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
