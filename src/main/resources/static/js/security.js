// Fetch CSRF token when the page loads
document.addEventListener('DOMContentLoaded', function() {
    fetchCsrfToken();
});

// Function to fetch CSRF token
function fetchCsrfToken() {
    fetch('/csrf')
        .then(response => response.json())
        .then(data => {
            // Store token for later use
            window.csrfToken = data.token;
            window.csrfHeaderName = data.headerName;
            
            // Configure all fetch requests to include the token
            const originalFetch = window.fetch;
            window.fetch = function(url, options = {}) {
                if (!options.headers) {
                    options.headers = {};
                }
                
                // Add CSRF header to all non-GET requests
                if (!options.method || options.method.toUpperCase() !== 'GET') {
                    options.headers[data.headerName] = data.token;
                }
                
                return originalFetch(url, options);
            };
        });
}
