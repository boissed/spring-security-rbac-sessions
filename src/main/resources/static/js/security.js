document.addEventListener('DOMContentLoaded', function () {
    const btn = document.getElementById('btn-secure-request');
    const responseContainer = document.getElementById('response-container');

    if (btn) {
        btn.addEventListener('click', function () {
            const tokenMeta = document.querySelector('meta[name="_csrf"]');
            const headerMeta = document.querySelector('meta[name="_csrf_header"]');

            if (!tokenMeta || !headerMeta) {
                responseContainer.textContent = 'Error: CSRF meta tags not found.';
                return;
            }

            const token = tokenMeta.getAttribute('content');
            const header = headerMeta.getAttribute('content');

            fetch('/api/secure-data', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    [header]: token
                },
                body: JSON.stringify({ test: 'data' })
            })
                .then(response => {
                    if (!response.ok) {
                        throw new Error(`HTTP error! status: ${response.status}`);
                    }
                    return response.json();
                })
                .then(data => {
                    responseContainer.textContent = JSON.stringify(data, null, 2);
                })
                .catch(error => {
                    responseContainer.textContent = 'Error: ' + error.message;
                });
        });
    }
});