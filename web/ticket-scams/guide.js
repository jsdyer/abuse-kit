const byId = id => document.getElementById(id);
const picker = byId('scenario');
const routes = [...document.querySelectorAll('article[data-for]')];
function update() {
  for (const item of routes) {
    item.hidden = picker.value !== 'all' && !item.dataset.for.split(' ').includes(picker.value);
  }
  const count = routes.filter(item => !item.hidden).length;
  byId('count').textContent = count + ' of ' + routes.length + ' options shown. Print includes all options.';
}
picker.parentElement.hidden = false;
picker.addEventListener('change', update);
window.addEventListener('pageshow', update);
update();
byId('print').parentElement.hidden = false;
byId('print').onclick = () => window.print();
byId('copy').onclick = async () => {
  const outline = byId('outline');
  try {
    await navigator.clipboard.writeText(outline.value);
    byId('notice').textContent = 'Blank outline copied. Paste it into your own notes or report.';
  } catch {
    outline.focus();
    outline.select();
    byId('notice').textContent = 'The outline is selected. Use your device’s Copy command.';
  }
};
