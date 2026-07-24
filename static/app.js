(function () {
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
      var msg = form.getAttribute('data-confirm') || '계속할까요?';
      if (!window.confirm(msg)) e.preventDefault();
    });
  });
})();
