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
            const ruleResult = await response.text();
            message.textContent = ruleResult + ' | Running ML analysis…';
            try {
                const ml = await tpRequest('api/detection/ml?' + params.toString(), {
                    method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest' }
                });
                message.textContent = ruleResult + ' | ' + await ml.text();
            } catch (mlError) {
                message.textContent = ruleResult + ' | ML: ' + mlError.message;
            }
        } catch (error) {
            message.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    });
})();
