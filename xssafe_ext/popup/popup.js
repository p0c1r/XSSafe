// popup.js
document.addEventListener('DOMContentLoaded', async () => {
  const enabledCheckbox = document.getElementById('enabled')
  const thresholdRange = document.getElementById('threshold')
  const thval = document.getElementById('thval')

  const st = await chrome.storage.local.get({ enabled: true, threshold: 0.5 })
  enabledCheckbox.checked = st.enabled
  thresholdRange.value = st.threshold
  thval.textContent = st.threshold

  enabledCheckbox.addEventListener('change', () => {
    chrome.storage.local.set({ enabled: enabledCheckbox.checked })
  })
  thresholdRange.addEventListener('input', () => {
    thval.textContent = thresholdRange.value
  })
  thresholdRange.addEventListener('change', () => {
    chrome.storage.local.set({ threshold: parseFloat(thresholdRange.value) })
  })
})
