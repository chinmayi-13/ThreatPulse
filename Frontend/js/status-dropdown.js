// Keep the existing select as the value source for live-logs.js.
(() => {
    const select = document.getElementById('logStatusFilter');
    if (!(select instanceof HTMLSelectElement)) return;
    const label = document.querySelector('label[for="logStatusFilter"]');
    const wrapper = document.createElement('div');
    wrapper.className = 'tp-status-dropdown';
    const trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.id = 'logStatusTrigger';
    trigger.className = 'input tp-status-trigger';
    trigger.setAttribute('aria-expanded', 'false');
    trigger.setAttribute('aria-controls', 'logStatusMenu');
    const value = document.createElement('span');
    value.id = 'logStatusValue';
    const arrow = document.createElement('span');
    arrow.className = 'tp-status-arrow';
    arrow.setAttribute('aria-hidden', 'true');
    trigger.append(value, arrow);
    const menu = document.createElement('div');
    menu.id = 'logStatusMenu';
    menu.className = 'tp-status-menu';
    menu.setAttribute('role', 'group');
    menu.setAttribute('aria-label', 'HTTP status code options');
    menu.hidden = true;
    const buttons = [];

    function sync() {
        value.textContent = select.selectedOptions[0]?.textContent || 'All statuses';
        buttons.forEach((button, i) => {
            button.setAttribute('aria-pressed', String(i === select.selectedIndex));
        });
    }
    function setOpen(open, focusBack = false) {
        menu.hidden = !open;
        trigger.setAttribute('aria-expanded', String(open));
        if (focusBack) trigger.focus();
    }

    for (const option of select.options) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'tp-status-option';
        button.textContent = option.textContent;
        button.addEventListener('click', () => {
            select.value = option.value;
            sync();
            setOpen(false, true);
            select.dispatchEvent(new Event('change', { bubbles: true }));
        });
        buttons.push(button);
        menu.append(button);
    }
    wrapper.append(trigger, menu);
    select.after(wrapper);
    select.hidden = true;
    if (label) {
        label.id = label.id || 'logStatusLabel';
        label.htmlFor = trigger.id;
        trigger.setAttribute('aria-labelledby', label.id + ' ' + value.id);
    }
    sync();
    select.addEventListener('change', sync);
    trigger.addEventListener('click', () => setOpen(menu.hidden));
    document.addEventListener('pointerdown', event => {
        if (!wrapper.contains(event.target)) setOpen(false);
    });
    wrapper.addEventListener('focusout', event => {
        if (event.relatedTarget && !wrapper.contains(event.relatedTarget)) setOpen(false);
    });
    wrapper.addEventListener('keydown', event => {
        if (event.key === 'Escape' && !menu.hidden) {
            event.preventDefault();
            setOpen(false, true);
        } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            const step = event.key === 'ArrowDown' ? 1 : -1;
            const current = buttons.indexOf(document.activeElement);
            setOpen(true);
            const next = current < 0 ? Math.max(0, select.selectedIndex)
                : (current + step + buttons.length) % buttons.length;
            buttons[next]?.focus();
        }
    });
})();
