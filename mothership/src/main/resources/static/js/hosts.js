// Глобальная переменная для хранения данных
let containersData = [];

// Функция для отображения всплывающего сообщения
function showMessage(title, details, type = 'info') {
    let toast = document.querySelector('.message-toast');
    if (!toast) {
        toast = document.createElement('div');
        toast.className = 'message-toast';
        document.body.appendChild(toast);
    }
    
    const timestamp = new Date().toLocaleTimeString('ru-RU', {hour:'2-digit', minute:'2-digit', second:'2-digit'});
    const headerIcon = type === 'config' ? '📄' : (type === 'cap' ? '🔓' : '📌');
    toast.innerHTML = `
        <strong style="color:#7bc5ff;">${headerIcon} ${title}</strong><br>
        <span style="font-size:12px; opacity:0.8;">${timestamp}</span><br>
        <span style="font-size:13px; font-family: monospace; display:inline-block; margin-top:6px;">${escapeHtml(details)}</span>
    `;
    toast.style.opacity = '1';
    toast.style.pointerEvents = 'none';
    
    clearTimeout(window.toastTimeout);
    window.toastTimeout = setTimeout(() => {
        if (toast) toast.style.opacity = '0';
    }, 4800);
}

function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/[&<>]/g, function(m) {
        if (m === '&') return '&amp;';
        if (m === '<') return '&lt;';
        if (m === '>') return '&gt;';
        return m;
    });
}

// Функция построения URL с параметрами
function buildUrlWithUniqueParams(basePath, newParams = {}) {
    const urlParams = new URLSearchParams();
    
    for (const [key, value] of Object.entries(newParams)) {
        if (value !== null && value !== undefined && value !== '') {
            urlParams.set(key, value);
        }
    }
    
    const queryString = urlParams.toString();
    return queryString ? `${basePath}?${queryString}` : basePath;
}

// Функция получения уникальных параметров из URL
function getUniqueUrlParams() {
    return new URLSearchParams(window.location.search);
}

async function loadHosts() {
    try {
        const urlParams = new URLSearchParams(window.location.search);
        
        const apiParams = new URLSearchParams();
        
        const filterMapping = {
            'mc': 'mc', 'me': 'me', 'seg': 'seg', 'st': 'st',
            'srv': 'srv', 'ss': 'ss', 'adm': 'adm', 't': 't', 'ip': 'ip'
        };
        
        for (const [frontKey, apiKey] of Object.entries(filterMapping)) {
            const value = urlParams.get(frontKey);
            if (value) apiParams.set(apiKey, value);
        }
        
        const page = urlParams.get('page') || '1';
        const limit = urlParams.get('limit') || '100';
        const oo = urlParams.get('oo') || '1';
        
        apiParams.set('p', page);
        apiParams.set('s', limit);
        apiParams.set('oo', oo);
        
        const apiUrl = `/web/api/hosts?${apiParams.toString()}`;
        
        const response = await fetch(apiUrl);
        if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
        
        const data = await response.json();
        
        if (!data || data.length === 0) {
            window.totalCount = 0;
            return [];
        }
        
        const totalCount = parseInt(data[0][0]);
        
        const hosts = data.slice(1).map(item => ({
            images_count: item[0],
            vuln_images_count: item[1],
            cvss: item[2],
            epss: item[3],
            segm: item[4],
            status: item[5],
            server: item[6],
            system: item[7],
            admin: item[8],
            time: item[9],
            ip: item[10]
        }));
        
        window.totalCount = totalCount;
        return hosts;
    } catch (error) {
        console.error('Ошибка загрузки хостов:', error);
        window.totalCount = 0;
        return [];
    }
}

// Функция для получения конфигов хоста
async function loadHostConfigs(host) {
    try {
        const response = await fetch(`/web/api/hosts/${encodeURIComponent(host)}/configs`);
        if (!response.ok) return null;
        return await response.json();
    } catch (error) {
        console.error('Ошибка загрузки конфигов:', error);
        return null;
    }
}

// Функция для получения capabilities хоста
async function loadHostCaps(host) {
    try {
        const response = await fetch(`/web/api/hosts/${encodeURIComponent(host)}/caps`);
        if (!response.ok) return null;
        return await response.json();
    } catch (error) {
        console.error('Ошибка загрузки caps:', error);
        return null;
    }
}

function initSearchFieldsFromUrl() {
    const urlParams = new URLSearchParams(window.location.search);
    
    const fieldMapping = {
        'cvss': 'mc',
        'epss': 'me',
        'seg': 'seg',
        'state': 'st',
        'server': 'srv',
        'system': 'ss',
        'admin': 'adm',
        'time': 't',
        'ip': 'ip'
    };
    
    document.querySelectorAll('.search-row input').forEach(input => {
        const fieldName = input.name;
        const paramName = fieldMapping[fieldName];
        
        if (paramName) {
            const value = urlParams.get(paramName);
            if (value) {
                input.value = value;
            }
        }
    });
}

function performSearch() {
    const urlParams = new URLSearchParams();
    
    const fieldMapping = {
        'cvss': 'mc',
        'epss': 'me',
        'seg': 'seg',
        'state': 'st',
        'server': 'srv',
        'system': 'ss',
        'admin': 'adm',
        'time': 't',
        'ip': 'ip'
    };
    
    document.querySelectorAll('.search-row input').forEach(input => {
        const fieldName = input.name;
        const paramName = fieldMapping[fieldName];
        
        if (paramName && input.value.trim()) {
            urlParams.set(paramName, input.value.trim());
        }
    });
    
    // Сохраняем параметры пагинации и сортировки
    const currentParams = new URLSearchParams(window.location.search);
    const page = currentParams.get('page') || '1';
    const limit = currentParams.get('limit') || '100';
    const oo = currentParams.get('oo') || '1';
    
    urlParams.set('page', page);
    urlParams.set('limit', limit);
    urlParams.set('oo', oo);
    
    const newUrl = `${window.location.pathname}?${urlParams.toString()}`;
    window.history.pushState({}, '', newUrl);
    
    renderTable();
}

function resetSearch() {
    document.querySelectorAll('.search-row input').forEach(input => {
        input.value = '';
    });
    
    const urlParams = new URLSearchParams();
    urlParams.set('page', '1');
    urlParams.set('limit', '100');
    urlParams.set('oo', '1');
    
    const newUrl = `${window.location.pathname}?${urlParams.toString()}`;
    window.history.pushState({}, '', newUrl);
    
    renderTable();
}

function initSearchHandlers() {
    const searchButton = document.getElementById('Search');
    if (searchButton) {
        searchButton.addEventListener('click', performSearch);
    }
    
    document.querySelectorAll('.search-row input').forEach(input => {
        input.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                performSearch();
            }
        });
    });
    
    const searchRow = document.querySelector('.search-row');
    if (searchRow && !document.getElementById('ResetSearch')) {
        const resetButton = document.createElement('button');
        resetButton.textContent = 'Сброс';
        resetButton.id = 'ResetSearch';
        resetButton.style.marginLeft = '5px';
        resetButton.addEventListener('click', resetSearch);
        searchRow.appendChild(resetButton);
    }
}

// Форматирование даты для отображения
function formatTimestamp(timestamp) {
    if (!timestamp) return '';
    try {
        const date = new Date(timestamp);
        return date.toLocaleString('ru-RU', {
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
    } catch (e) {
        return String(timestamp);
    }
}

// Функция применения серверной сортировки
function applyServerSort(columnIndex, defaultDirection = 'asc') {
    const urlParams = new URLSearchParams(window.location.search);
    let currentOo = parseInt(urlParams.get('oo')) || 0;
    
    let newOo;
    
    // Если кликнули на ту же колонку - меняем направление
    if (Math.abs(currentOo) === columnIndex) {
        newOo = -currentOo;
    } else {
        // Новая колонка - устанавливаем переданное направление
        newOo = defaultDirection === 'asc' ? columnIndex : -columnIndex;
    }
    
    // Обновляем URL параметр
    urlParams.set('oo', newOo);
    
    // Сохраняем в историю и перезагружаем данные
    const newUrl = `${window.location.pathname}?${urlParams.toString()}`;
    window.history.pushState({}, '', newUrl);
    
    // Перезагружаем данные таблицы
    renderTable();
}

// Функция обновления индикаторов сортировки
function updateSortIndicators() {
    const urlParams = new URLSearchParams(window.location.search);
    const currentOo = parseInt(urlParams.get('oo')) || 0;
    
    document.querySelectorAll('#mainAuditTable th.sortable').forEach(th => {
        const columnIndex = parseInt(th.dataset.columnIndex);
        th.classList.remove('sort-asc', 'sort-desc');
        
        if (Math.abs(currentOo) === columnIndex) {
            th.classList.add(currentOo > 0 ? 'sort-asc' : 'sort-desc');
        }
    });
}

// Функция инициализации серверной сортировки
function initServerSideSorting() {
    const headers = document.querySelectorAll('#mainAuditTable th.sortable');
    
    headers.forEach(th => {
        const columnIndex = parseInt(th.dataset.columnIndex);
        const defaultDirection = th.dataset.defaultDirection || 'asc';
        
        // Добавляем обработчик клика
        th.addEventListener('click', () => {
            applyServerSort(columnIndex, defaultDirection);
        });
        
        // Добавляем визуальный индикатор сортировки (если его еще нет)
        if (!th.querySelector('.sort-indicator')) {
            const indicator = document.createElement('span');
            indicator.className = 'sort-indicator';
            th.appendChild(indicator);
        }
    });
    
    // Обновляем индикаторы при загрузке
    updateSortIndicators();
}

// Функция обновления заголовков таблицы с атрибутами сортировки
function updateTableHeaders() {
    const theadRow = document.querySelector('#mainAuditTable thead tr');
    if (!theadRow) return;
    
    // Очищаем существующие заголовки
    theadRow.innerHTML = '';
    
    // Создаем новые заголовки с правильными атрибутами
    const headers = [
        { text: 'Образы', columnIndex: null, sortable: false },
        { text: 'CVSS', columnIndex: 1, sortable: true, defaultDirection: 'desc' },
        { text: 'EPSS', columnIndex: 2, sortable: true, defaultDirection: 'desc' },
        { text: 'Сегм', columnIndex: 3, sortable: true, defaultDirection: 'asc' },
        { text: 'Статус', columnIndex: 4, sortable: true, defaultDirection: 'asc' },
        { text: 'Сервер', columnIndex: 5, sortable: true, defaultDirection: 'asc' },
        { text: 'IP', columnIndex: 6, sortable: true, defaultDirection: 'asc' },
        { text: 'Система', columnIndex: 7, sortable: true, defaultDirection: 'asc' },
        { text: 'Администратор', columnIndex: 8, sortable: true, defaultDirection: 'asc' },
        { text: 'Время', columnIndex: 9, sortable: true, defaultDirection: 'desc' },
        { text: 'Анализ конфигов', columnIndex: null, sortable: false },
        { text: 'Анализ возможностей', columnIndex: null, sortable: false }
    ];
    
    headers.forEach((header, index) => {
        const th = document.createElement('th');
        th.textContent = header.text;
        
        if (header.sortable && header.columnIndex) {
            th.className = 'sortable';
            th.dataset.columnIndex = header.columnIndex;
            if (header.defaultDirection) {
                th.dataset.defaultDirection = header.defaultDirection;
            }
        }
        
        theadRow.appendChild(th);
    });
}

// Функция для получения EPSS
async function getEpss() {
    try {
        const response = await fetch('/web/api/get_epss');
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        const data = await response.json();
        console.log('EPSS value:', data);
        return data;
    } catch (error) {
        console.error('Error fetching EPSS:', error);
        throw error;
    }
}

// Функция для получения CVSS
async function getCvss() {
    try {
        const response = await fetch('/web/api/get_cvss');
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        const data = await response.json();
        console.log('CVSS value:', data);
        return data;
    } catch (error) {
        console.error('Error fetching CVSS:', error);
        throw error;
    }
}

let num_epss = 0;
let num_cvss = 0;

async function renderTable() {
    containersData = await loadHosts();
    const tbody = document.getElementById('dynamicTableBody');
    tbody.innerHTML = '';
    
    num_epss = await getEpss();
    num_cvss = await getCvss();
    containersData.forEach(item => {
        const row = tbody.insertRow();
        
        // 1. Образы (ссылки)
        const cellImages = row.insertCell(0);
        const imagesUrl = buildUrlWithUniqueParams('/images', { r: item.server });
        const vulnImagesUrl = buildUrlWithUniqueParams('/images', { r: item.server, tv: 'true'});
        cellImages.innerHTML = `<a href="${imagesUrl}" class="cell-link" title="Все образы хоста ${escapeHtml(item.server)}">${item.images_count}</a> / <a href="${vulnImagesUrl}" class="cell-link" title="Уязвимые образы хоста ${escapeHtml(item.server)}">${item.vuln_images_count}</a>`;
        
        // 2. CVSS (с цветным фоном и ссылкой)
        const cellCvss = row.insertCell(1);
        cellCvss.style.backgroundColor = setColoreCVSS(Number(item.cvss),Number(num_cvss));
        const cvssUrl = buildUrlWithUniqueParams('/hosts', { mc: item.cvss });
        cellCvss.innerHTML = `<a href="${cvssUrl}" class="cell-link">${item.cvss || ''}</a>`;
        
        // 3. EPSS (цветной фон и ссылка)
        const cellEpss = row.insertCell(2);
        cellEpss.style.backgroundColor = setColoreEPSS(Number(item.epss),Number(num_epss));
        const epssUrl = buildUrlWithUniqueParams('/hosts', { me: item.epss });
        cellEpss.innerHTML = `<a href="${epssUrl}" class="cell-link">${item.epss ? item.epss + '%' : ''}</a>`;
        
        // 4. Сегм (ссылка)
        const cellSegm = row.insertCell(3);
        const segmUrl = buildUrlWithUniqueParams('/hosts', { seg: item.segm });
        cellSegm.innerHTML = `<a href="${segmUrl}" class="cell-link">${item.segm || ''}</a>`;
        
        // 5. Статус (ссылка)
        const cellStatus = row.insertCell(4);
        const statusUrl = buildUrlWithUniqueParams('/hosts', { st: item.status });
        cellStatus.innerHTML = `<a href="${statusUrl}" class="cell-link">${item.status || ''}</a>`;
        
        // 6. Сервер (ссылка + кнопка сканирования)
        const cellServer = row.insertCell(5);
        cellServer.innerHTML = '';
        const serverContainer = document.createElement('div');
        serverContainer.className = 'server-container';

        const serverUrl = buildUrlWithUniqueParams('/hosts', { srv: item.server });
        const serverLink = document.createElement('a');
        serverLink.href = serverUrl;
        serverLink.className = 'cell-link server-link';
        serverLink.textContent = item.server;
        serverContainer.appendChild(serverLink);

        const rescanButton = document.createElement('button');
        rescanButton.textContent = 'Сканировать';
        rescanButton.className = 'btn-rescan';
        rescanButton.addEventListener('click', (e) => {
            e.stopPropagation();
            showMessage(`Сканирование [${item.server}]`, 'Запущено сканирование сервера...', 'info');
        });
        serverContainer.appendChild(rescanButton);
        cellServer.appendChild(serverContainer);  

        // 7. IP адрес (ссылка)
        const cellIP = row.insertCell(6);
        const ipUrl = buildUrlWithUniqueParams('/hosts', { ip: item.ip });
        cellIP.innerHTML = `<a href="${ipUrl}" class="cell-link">${item.ip || ''}</a>`;

        // 8. Система (ссылка)
        const cellSystem = row.insertCell(7);
        const systemUrl = buildUrlWithUniqueParams('/hosts', { ss: item.system });
        cellSystem.innerHTML = `<a href="${systemUrl}" class="cell-link">${item.system || ''}</a>`;
        
        // 9. Администратор (ссылка)
        const cellAdmin = row.insertCell(8);
        const adminUrl = buildUrlWithUniqueParams('/hosts', { adm: item.admin });
        cellAdmin.innerHTML = `<a href="${adminUrl}" class="cell-link">${item.admin || ''}</a>`;
        
        // 10. Время (ссылка)
        const cellTime = row.insertCell(9);
        const timeUrl = buildUrlWithUniqueParams('/hosts', { t: item.time });
        cellTime.innerHTML = `<a href="${timeUrl}" class="cell-link">${formatTimestamp(item.time)}</a>`;
        
        // IP адрес (добавляем как data-атрибут если нужно)
        if (item.ip) {
            row.dataset.ip = item.ip;
        }

        // 11. Анализ конфигов (кнопка)
        const cellConfigBtn = row.insertCell(10);
        const configButton = document.createElement('button');
        configButton.textContent = 'Анализ конфигов';
        configButton.className = 'row-action-btn config';
        configButton.addEventListener('click', async (e) => {
            e.stopPropagation();
            configButton.disabled = true;
            configButton.textContent = 'Загрузка...';
            
            const configData = await loadHostConfigs(item.server);
            
            configButton.disabled = false;
            configButton.textContent = 'Анализ конфигов';
            
            if (configData && configData.length >= 3) {
                const details = `Файл: ${configData[1]}\nСодержимое: ${configData[2]}\nПроблемы: ${configData[3] || 'Нет'}`;
                showMessage(`Анализ конфигов [${item.server}]`, details, 'config');
            } else {
                showMessage(`Анализ конфигов [${item.server}]`, 'Конфигурация не найдена', 'config');
            }
        });
        cellConfigBtn.appendChild(configButton);
        
        // 12. Анализ возможностей (кнопка)
        const cellCapBtn = row.insertCell(11);
        const capButton = document.createElement('button');
        capButton.textContent = 'Анализ возможностей';
        capButton.className = 'row-action-btn capability';
        capButton.addEventListener('click', async (e) => {
            e.stopPropagation();
            capButton.disabled = true;
            capButton.textContent = 'Загрузка...';
            
            const capsData = await loadHostCaps(item.server);
            
            capButton.disabled = false;
            capButton.textContent = 'Анализ возможностей';
            
            if (capsData && capsData.length >= 10) {
                const details = 
                    `Привилегированный: ${capsData[1] || 'Нет'}\n` +
                    `Capabilities: ${capsData[2] || 'Нет'}\n` +
                    `Пользователь: ${capsData[3] || 'Нет'}\n` +
                    `ReadOnly FS: ${capsData[4] || 'Нет'}\n` +
                    `Сеть: ${capsData[5] || 'Нет'}\n` +
                    `Mounts: ${capsData[6] || 'Нет'}\n` +
                    `Memory: ${capsData[7] || 'Нет'}\n` +
                    `CPU: ${capsData[8] || 'Нет'}\n` +
                    `PIDs: ${capsData[9] || 'Нет'}\n` +
                    `Логирование: ${capsData[10] || 'Нет'}`;
                showMessage(`Анализ возможностей [${item.server}]`, details, 'cap');
            } else {
                showMessage(`Анализ возможностей [${item.server}]`, 'Данные о возможностях не найдены', 'cap');
            }
        });
        cellCapBtn.appendChild(capButton);
    });
    
    const totalRecords = window.totalCount || '0';
    document.getElementById('recordsCount').innerText = `Всего записей: ${totalRecords}`;
    
    // Обновляем пагинацию
    if (typeof updatePagination === 'function') {
        updatePagination();
    }
    
    // Обновляем индикаторы сортировки
    updateSortIndicators();
}

// Функции для сводной информации
function gatherServersInfo() {
    const serversList = containersData.map(item => `• ${item.server} (${item.system}, админ: ${item.admin}, IP: ${item.ip || 'N/A'})`).join('\n');
    return `СПИСОК СЕРВЕРОВ (${containersData.length} шт):\n${serversList}`;
}

function gatherImagesInfo() {
    const imagesList = containersData.map(item => `• образов: ${item.images_count} (уязвимых: ${item.vuln_images_count}) | сегмент: ${item.segm} | статус: ${item.status}`).join('\n');
    return `ИНФОРМАЦИЯ ОБ ОБРАЗАХ:\n${imagesList}`;
}

function gatherVulnerabilitiesInfo() {
    let vulnReport = 'УЯЗВИМОСТИ (CVSS / EPSS):\n';
    containersData.forEach(item => {
        let risk = '';
        if (parseFloat(item.cvss) >= 7.0) risk = 'ВЫСОКИЙ РИСК';
        else if (parseFloat(item.cvss) >= 4.0) risk = 'СРЕДНИЙ РИСК';
        else risk = 'НИЗКИЙ РИСК';
        vulnReport += `• ${item.images_count} образов | CVSS ${item.cvss} | EPSS ${item.epss} | ${risk} | сервер: ${item.server} | IP: ${item.ip || 'N/A'}\n`;
    });
    vulnReport += '\n* Рекомендации: обновить образы с CVSS > 7.0, применить патчи.';
    return vulnReport;
}

// Инициализация страницы
async function init() {
    // Обновляем заголовки таблицы с атрибутами сортировки
    updateTableHeaders();
    
    // Инициализируем поля поиска из URL
    initSearchFieldsFromUrl();
    
    // Инициализируем обработчики поиска
    initSearchHandlers();
    
    // Инициализируем серверную сортировку
    initServerSideSorting();
    
    // Загружаем данные и отрисовываем таблицу
    await renderTable();
    
    const extraStyle = document.createElement('style');
    extraStyle.textContent = `
        .message-toast {
            white-space: pre-wrap;
            font-family: 'JetBrains Mono', monospace;
            line-height: 1.4;
            border-right: 2px solid #ffaa44;
            max-height: 400px;
            overflow-y: auto;
            font-size: 12px;
            position: fixed;
            bottom: 20px;
            right: 20px;
            background: #1e1e1e;
            color: #d4d4d4;
            border: 1px solid #ffaa44;
            border-radius: 6px;
            padding: 12px 16px;
            z-index: 9999;
            pointer-events: none;
            transition: opacity 0.3s;
            max-width: 500px;
        }
        .nav-btn.active {
            transform: scale(0.96);
            background: #007acc;
        }
        .row-action-btn {
            padding: 4px 8px;
            border: none;
            border-radius: 3px;
            cursor: pointer;
            font-size: 12px;
            transition: all 0.2s;
        }
        .row-action-btn.config {
            background: #4a90d9;
            color: white;
        }
        .row-action-btn.capability {
            background: #d97a4a;
            color: white;
        }
        .row-action-btn:hover {
            opacity: 0.8;
        }
        .row-action-btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
        }
        .btn-rescan {
            padding: 2px 6px;
            font-size: 11px;
            margin-left: 5px;
            background: #ffaa44;
            border: none;
            border-radius: 3px;
            cursor: pointer;
            color: white;
        }
        .btn-rescan:hover {
            background: #ff8c00;
        }
        .server-container {
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        th.sortable {
            cursor: pointer;
            user-select: none;
            position: relative;
            padding-right: 20px;
        }
        th.sortable:hover {
            background-color: rgba(0, 0, 0, 0.05);
        }
        .sort-indicator {
            position: absolute;
            right: 5px;
            opacity: 0.6;
        }
        th.sort-asc .sort-indicator::after {
            content: " ▲";
            opacity: 1;
            font-weight: bold;
        }
        th.sort-desc .sort-indicator::after {
            content: " ▼";
            opacity: 1;
            font-weight: bold;
        }
        th:not(.sort-asc):not(.sort-desc) .sort-indicator::after {
            content: " ⇅";
            opacity: 0.3;
        }
    `;
    document.head.appendChild(extraStyle);
}

// Обработчики для кнопок навигации
document.querySelectorAll('.nav-btn[data-href]').forEach(btn => {
    btn.addEventListener('click', function() {
        window.location.href = this.dataset.href;
    });
});

// Инициализация при загрузке DOM
document.addEventListener('DOMContentLoaded', () => {
    init();
});