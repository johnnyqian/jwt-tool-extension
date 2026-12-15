/* JWT Studio - open the full view when the toolbar icon is clicked */
const APP_URL = chrome.runtime.getURL('app.html');

chrome.action.onClicked.addListener(() => {
  chrome.tabs.create({ url: APP_URL });
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.action.setTitle({ title: 'Open JWT Studio' });
});