(function () {
  var root = document.getElementById('chat');
  if (!root) return;
  var roomId = root.getAttribute('data-room-id');
  if (!roomId) return;

  var socket = io({ withCredentials: true });
  socket.on('connect', function () {
    socket.emit('join', { room_id: roomId });
  });
  socket.on('message', function (data) {
    if (data.room_id && data.room_id !== roomId) return;
    var messages = document.getElementById('messages');
    var item = document.createElement('li');
    var strong = document.createElement('strong');
    strong.textContent = data.username;
    item.appendChild(strong);
    item.appendChild(document.createTextNode(': ' + data.message + ' '));
    var span = document.createElement('span');
    span.className = 'muted';
    span.textContent = data.created_at || '';
    item.appendChild(span);
    messages.appendChild(item);
    messages.scrollTop = messages.scrollHeight;
  });
  socket.on('error', function (data) {
    var el = document.getElementById('chat_error');
    el.classList.remove('hidden');
    el.textContent = data.message || '오류';
  });

  function sendMessage() {
    var input = document.getElementById('chat_input');
    var message = input.value;
    if (!message) return;
    socket.emit('send_message', { room_id: roomId, message: message });
    input.value = '';
  }

  var sendBtn = document.getElementById('chat_send');
  if (sendBtn) sendBtn.addEventListener('click', sendMessage);
  var input = document.getElementById('chat_input');
  if (input) {
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') sendMessage();
    });
  }
})();
