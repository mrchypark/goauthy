document.querySelectorAll('.theme-color-row').forEach(row => {
  const picker = row.querySelector('input[type="color"]');
  const text = row.querySelector('input[type="text"]');
  if (!picker || !text) return;
  picker.addEventListener('input', () => { text.value = picker.value; });
  text.addEventListener('input', () => {
    const v = text.value.trim();
    if (/^#[0-9a-fA-F]{6}$/.test(v)) picker.value = v.toLowerCase();
  });
});
