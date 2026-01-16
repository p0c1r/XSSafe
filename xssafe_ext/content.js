console.warn('🟢 XSSAFE content.js loaded')

function inject (src) {
  try {
    const s = document.createElement('script')
    s.src = chrome.runtime.getURL(src)
    s.defer = true
    ;(document.head || document.documentElement).appendChild(s)
    console.warn(`🟢 injection requested: ${src}`)
  } catch (e) {
    console.error('🔴 XSSAFE: inject failed', e)
  }
}

inject('ort.min.js')
inject('page.js')

window.addEventListener('message', ev => {
  if (ev.source !== window) return
  const msg = ev.data
  if (!msg || msg.type !== 'xssafe-ready') return

  console.warn('🟢 XSSAFE received ready from page.js — sending init')

  chrome.storage.local.get({ enabled: true, threshold: 0.5 }, st => {
    window.postMessage(
      {
        type: 'xssafe-init',
        resources: {
          modelUrl: chrome.runtime.getURL('model.onnx'),
          featuresUrl: chrome.runtime.getURL('features.json')
        },
        settings: st
      },
      '*'
    )
    console.warn('🟢 XSSAFE init sent', st)
  })
})

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return
  const newSettings = {}
  for (const k in changes) newSettings[k] = changes[k].newValue
  window.postMessage({ type: 'xssafe-settings', settings: newSettings }, '*')
  console.warn('🟢 XSSAFE forwarded storage change', newSettings)
})
