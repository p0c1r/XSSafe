;(() => {
  console.log('🟢 [XSSafe] page script loaded')

  try {
    window.postMessage({ type: 'xssafe-ready' }, '*')
    console.warn('🟢 XSSAFE posted ready')
  } catch (e) {
    console.error('🔴 [XSSafe] failed to post ready', e)
  }

  let ENABLED = true
  let THRESHOLD = 0.5
  let resources = null
  let featureMeta = null
  let session = null
  let sessionReady = null
  let interceptorsInstalled = false

  async function waitForOrt (timeoutMs = 5000) {
    const start = Date.now()
    while (typeof ort === 'undefined') {
      if (Date.now() - start > timeoutMs) throw new Error('ort not available')
      await new Promise(r => setTimeout(r, 20))
    }
    return ort
  }

  function applySettings (s) {
    if (!s) return
    if (typeof s.threshold === 'number') {
      THRESHOLD = s.threshold
      console.warn('🟢 [XSSafe] THRESHOLD updated ->', THRESHOLD)
    }
    if (typeof s.enabled === 'boolean') {
      ENABLED = s.enabled
      console.warn('🟢 [XSSafe] ENABLED updated ->', ENABLED)
    }
  }

  async function initWithResources (res, settings = {}) {
    if (!res || !res.modelUrl || !res.featuresUrl) {
      console.warn('🔴 [XSSafe] init skip: missing resource URLs', res)
      return
    }
    resources = res
    applySettings(settings)

    try {
      await waitForOrt()
      console.log('🟢 [XSSafe] ort runtime available')
    } catch (e) {
      console.error('🔴 [XSSafe] ort not available', e)
      return
    }

    try {
      featureMeta = await fetch(resources.featuresUrl).then(r => r.json())
      if (
        featureMeta &&
        typeof featureMeta.threshold_default === 'number' &&
        !('threshold' in settings)
      ) {
        THRESHOLD = featureMeta.threshold_default
      }
      console.log('🟢 [XSSafe] loaded features meta', featureMeta)
    } catch (e) {
      console.error('🔴 [XSSafe] failed to fetch features.json', e)
      return
    }

    sessionReady = (async () => {
      try {
        session = await ort.InferenceSession.create(resources.modelUrl, {
          executionProviders: ['wasm'],
          graphOptimizationLevel: 'all'
        })
        console.log('[XSSafe] ONNX session created')
      } catch (e) {
        console.error('[XSSafe] ONNX session create failed', e)
        session = null
      }
    })()

    await sessionReady
    setupInterceptors()
    checkReflectedXSS()
  }

  function extractFeatures (s) {
    s = s == null ? '' : String(s)
    const ls = s.toLowerCase()
    return [
      s.length,
      (s.match(/</g) || []).length,
      (s.match(/>/g) || []).length,
      (ls.match(/script/g) || []).length,
      [
        'onclick',
        'onerror',
        'onload',
        'onmouseover',
        'onfocus',
        'onblur'
      ].reduce((acc, t) => acc + (ls.includes(t) ? 1 : 0), 0),
      (ls.match(/javascript:/g) || []).length,
      (ls.match(/eval\(/g) || []).length,
      s.includes('setTimeout(') && /['"]/.test(s) ? 1 : 0,
      [...s].filter(c => `<>"';/\\`.includes(c)).length,
      (s.match(/=/g) || []).length,
      (s.match(/%/g) || []).length
    ]
  }

  async function isAllowed (payload) {
    if (!ENABLED) return { allow: true, score: 0 }
    if (!session) {
      console.warn('🟡 [XSSafe] session not ready, allowing by default')
      return { allow: true, score: 0 }
    }

    const fv = extractFeatures(payload)
    const arr = new Float32Array(fv.length)
    for (let i = 0; i < fv.length; i++) arr[i] = fv[i]

    try {
      const inputName =
        session.inputNames && session.inputNames[0]
          ? session.inputNames[0]
          : 'float_input'
      const tensor = new ort.Tensor('float32', arr, [1, arr.length])
      const feeds = {}
      feeds[inputName] = tensor

      const results = await session.run(feeds)

      const outputs = Object.values(results)
      const out = outputs.length > 1 ? outputs[1] : outputs[0]

      if (out && out.data && typeof out.data.length === 'number') {
        const len = out.data.length
        let score = 0

        if (len >= 2) score = Number(out.data[1])
        else if (len === 1) score = Number(out.data[0])
        else score = 0

        if (!isFinite(score)) score = 0

        const allow = score < THRESHOLD
        return { allow, score }
      } else {
        console.warn(
          '🟡 [XSSafe] Unexpected ONNX output shape; allowing by default'
        )
        return { allow: true, score: 0 }
      }
    } catch (e) {
      console.error('🔴 [XSSafe] inference error (final fallback)', e)
      return { allow: true, score: 0, error: e.toString() }
    }
  }

  async function checkReflectedXSS () {
    if (!ENABLED) return

    const url = new URL(window.location.href)
    const checkList = []

    for (const [key, value] of url.searchParams.entries()) {
      checkList.push({ type: 'param', key, value })
    }

    if (url.hash && url.hash.length > 1) {
      try {
        const hashVal = decodeURIComponent(url.hash.slice(1))
        checkList.push({ type: 'hash', key: '#', value: hashVal })
      } catch (e) {
        checkList.push({ type: 'hash', key: '#', value: url.hash.slice(1) })
      }
    }

    if (url.pathname && url.pathname.length > 1) {
      try {
        const pathVal = decodeURIComponent(url.pathname)
        checkList.push({ type: 'path', key: 'pathname', value: pathVal })
      } catch (e) {
        checkList.push({ type: 'path', key: 'pathname', value: url.pathname })
      }
    }

    if (document.referrer && document.referrer.length > 0) {
      checkList.push({
        type: 'referrer',
        key: 'document.referrer',
        value: document.referrer
      })
      try {
        const refDecoded = decodeURIComponent(document.referrer)
        if (refDecoded !== document.referrer) {
          checkList.push({
            type: 'referrer',
            key: 'document.referrer (decoded)',
            value: refDecoded
          })
        }
      } catch (e) {}
    }

    for (const item of checkList) {
      if (!item.value) continue

      const r = await isAllowed(item.value)
      if (!r.allow) {
        console.warn(
          `🔴 [XSSafe] Reflected XSS detected in ${item.type} "${item.key}":`,
          item.value,
          r
        )
        // TODO: добавить санитизацию
      }
    }
  }

  function setupInterceptors () {
    if (interceptorsInstalled) return
    interceptorsInstalled = true
    console.log('🟢 [XSSafe] installing interceptors')

    try {
      const desc = Object.getOwnPropertyDescriptor(
        Element.prototype,
        'innerHTML'
      )
      if (desc && desc.set) {
        Object.defineProperty(Element.prototype, 'innerHTML', {
          set: function (v) {
            isAllowed(v).then(r => {
              if (r.allow) {
                desc.set.call(this, v)
              } else console.warn('🟡 [XSSafe] innerHTML blocked', r)
            })
          },
          get: desc.get,
          configurable: desc.configurable,
          enumerable: desc.enumerable
        })
      }
    } catch (e) {
      console.warn('🟡 [XSSafe] innerHTML interceptor failed', e)
    }

    try {
      const origWrite = document.write
      document.write = function (...args) {
        const s = args.join('')
        isAllowed(s).then(r => {
          if (r.allow) origWrite.apply(document, args)
          else console.warn('🟡 [XSSafe] document.write blocked', r)
        })
      }
    } catch (e) {
      console.warn('🔴 [XSSafe] document.write interceptor failed', e)
    }

    try {
      const origSetAttr = Element.prototype.setAttribute
      Element.prototype.setAttribute = function (name, value) {
        if (/^on/i.test(name) && typeof value === 'string') {
          isAllowed(value).then(r => {
            if (r.allow) origSetAttr.call(this, name, value)
            else console.warn('🟡 [XSSafe] inline handler blocked', r)
          })
          return
        }
        return origSetAttr.call(this, name, value)
      }
    } catch (e) {
      console.warn('🟡 [XSSafe] setAttribute interceptor failed', e)
    }

    try {
      const origEval = window.eval
      window.eval = function (code) {
        isAllowed(code).then(r => {
          if (r.allow) {
            try {
              return origEval.call(window, code)
            } catch (e) {}
          } else {
            console.warn('🟡 [XSSafe] eval blocked', r)
          }
        })
      }
    } catch (e) {
      console.warn('🟡 [XSSafe] eval interceptor failed', e)
    }

    try {
      const origSetTimeout = window.setTimeout
      window.setTimeout = function (fn, timeout, ...rest) {
        if (typeof fn === 'string') {
          isAllowed(fn).then(r => {
            if (r.allow) origSetTimeout(fn, timeout, ...rest)
            else console.warn('🟡 [XSSafe] setTimeout string blocked', r)
          })
          return 0
        }
        return origSetTimeout(fn, timeout, ...rest)
      }
    } catch (e) {
      console.warn('🟡 [XSSafe] setTimeout interceptor failed', e)
    }

    try {
      const origPushState = history.pushState
      history.pushState = function (...args) {
        origPushState.apply(this, args)
        setTimeout(checkReflectedXSS, 0)
      }
      const origReplaceState = history.replaceState
      history.replaceState = function (...args) {
        origReplaceState.apply(this, args)
        setTimeout(checkReflectedXSS, 0)
      }
      window.addEventListener('popstate', () =>
        setTimeout(checkReflectedXSS, 0)
      )
      window.addEventListener('hashchange', () =>
        setTimeout(checkReflectedXSS, 0)
      )
    } catch (e) {
      console.warn('🟡 [XSSafe] history interceptor failed', e)
    }

    console.log('🟢 [XSSafe] interceptors installed')
  }

  window.addEventListener('message', ev => {
    if (ev.source !== window) return
    const msg = ev.data
    if (!msg || typeof msg !== 'object') return

    if (msg.type === 'xssafe-init') {
      initWithResources(msg.resources, msg.settings).catch(e => {
        console.error('🔴 [XSSafe] initWithResources error', e)
      })
    } else if (msg.type === 'xssafe-settings') {
      applySettings(msg.settings)
    }
  })

  window.__xssafe = {
    isAllowed,
    applySettings,
    getState: () => ({
      ENABLED,
      THRESHOLD,
      resources,
      featureMeta,
      session: !!session
    })
  }

  console.log('🟢 [XSSafe] page script ready and waiting for init')
})()
