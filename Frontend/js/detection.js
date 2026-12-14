(() => {
    const button = document.getElementById('runDetection');
    const message = document.getElementById('detectionMessage');
    const website = document.getElementById('logWebsiteFilter');
    button.addEventListener('click', async () => {
        button.disabled = true;
        message.textContent = 'Checking stored logs for suspicious activity…';
        const params = new URLSearchParams();
        if (website.value) params.set('website_id', website.value);
        try {
            const response = await tpRequest('api/detection/run?' + params.toString(), {
                method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest' }
            });
            message.textContent = await response.text();
        } catch (error) {
            message.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    });
})();
