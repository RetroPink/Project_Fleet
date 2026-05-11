
// простой esc-ape для безопасности вывода
function escapeHtml(str) {
    return str.replace(/[&<>]/g, function(m) {
        if (m === '&') return '&amp;';
        if (m === '<') return '&lt;';
        if (m === '>') return '&gt;';
        return m;
    }).replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, function(c) {
        return c;
    });
}

async function loadImages() {
    try {
        const urlParams = getUniqueUrlParams();
        const apiUrl = `/web/api/images?${urlParams.toString()}`;
        
        const response = await fetch(apiUrl);
        const data = await response.json();

        const totalCount = parseInt(data[0][0]);
        
        // Остальные элементы — данные хостов
        const images = data.slice(1).map(item => ({
            servers: item[0],
            cvss: item[1],
            epss: item[2],
            image: item[3],
            hash: item[4],
            packs_count: item[5],
            vuln_packs_count: item[6],
            time: item[7]
        }));

        window.totalCount = totalCount;
        
        return images;
    } catch (error) {
        console.error('Ошибка загрузки образов:', error);
        return [];
    }
}

// Функция для инициализации полей поиска из URL
function initSearchFieldsFromUrl() {
    const urlParams = new URLSearchParams(window.location.search);
    
    // Маппинг полей ввода на параметры URL
    const fieldMapping = {
        'cvss': 'mc',
        'epss': 'me',
        'image': 'img',
        'hash': 'h',
        'time': 't'
    };
    
    // Заполняем поля значениями из URL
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

// Функция для выполнения поиска
function performSearch() {
    const urlParams = new URLSearchParams();
    
    // Собираем значения из полей поиска
    const cvssInput = document.querySelector('input[name="cvss"]');
    const epssInput = document.querySelector('input[name="epss"]');
    const imageInput = document.querySelector('input[name="image"]');
    const hashInput = document.querySelector('input[name="hash"]');
    const timeInput = document.querySelector('input[name="time"]');
    
    // Добавляем только непустые значения
    if (cvssInput.value.trim()) urlParams.set('mc', cvssInput.value.trim());
    if (epssInput.value.trim()) urlParams.set('me', epssInput.value.trim());
    if (imageInput.value.trim()) urlParams.set('img',imageInput.value.trim());
    if (hashInput.value.trim()) urlParams.set('h',hashInput.value.trim());
    if (timeInput.value.trim()) urlParams.set('t', timeInput.value.trim());
    
    // Сохраняем параметры пагинации и сортировки
    const currentParams = new URLSearchParams(window.location.search);
    const page = currentParams.get('page');
    const limit = currentParams.get('limit');
    const oo = currentParams.get('oo');
    
    if (page) urlParams.set('page', page);
    if (limit) urlParams.set('limit', limit);
    if (oo) urlParams.set('oo', oo);
    
    // Обновляем URL и перезагружаем данные
    const newUrl = `${window.location.pathname}?${urlParams.toString()}`;
    window.history.pushState({}, '', newUrl);
    
    // Перезагружаем таблицу
    renderTable();
}

// Функция для сброса поиска
function resetSearch() {
    // Очищаем все поля поиска
    document.querySelectorAll('.search-row input').forEach(input => {
        input.value = '';
    });
    
    // Сохраняем только параметры пагинации и сортировки
    const currentParams = new URLSearchParams(window.location.search);
    const urlParams = new URLSearchParams();
    
    const page = currentParams.get('page');
    const limit = currentParams.get('limit');
    const oo = currentParams.get('oo');
    
    if (page) urlParams.set('page', page);
    if (limit) urlParams.set('limit', limit);
    if (oo) urlParams.set('oo', oo);
    
    // Обновляем URL и перезагружаем данные
    const newUrl = `${window.location.pathname}?${urlParams.toString()}`;
    window.history.pushState({}, '', newUrl);
    
    renderTable();
}

// Инициализация обработчиков поиска
function initSearchHandlers() {
    // Обработчик кнопки поиска
    const searchButton = document.getElementById('Search');
    if (searchButton) {
        searchButton.addEventListener('click', performSearch);
    }
    
    // Добавляем обработку Enter в полях поиска
    document.querySelectorAll('.search-row input').forEach(input => {
        input.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                performSearch();
            }
        });
    });
    
    // Добавляем кнопку сброса поиска (опционально)
    const searchRow = document.querySelector('.search-row');
    if (searchRow) {
        const resetButton = document.createElement('button');
        resetButton.textContent = 'Сброс';
        resetButton.id = 'ResetSearch';
        resetButton.style.marginLeft = '5px';
        resetButton.addEventListener('click', resetSearch);
        searchRow.appendChild(resetButton);
    }
}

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

// отрисовка таблицы с кнопками для каждой строки
async function renderTable() {
    const containersData = await loadImages(); // убрали лишнее объявление
    const tbody = document.getElementById('dynamicTableBody');
    tbody.innerHTML = '';
    
    num_epss = await getEpss();
    num_cvss = await getCvss();
    containersData.forEach(item => {
        const row = tbody.insertRow();
        
        // 1. Пакеты
        const cellPacks = row.insertCell(0);
        const imagesUrl = buildUrlWithUniqueParams('/packs', { r: item.image });
        const vulnImagesUrl = buildUrlWithUniqueParams('/packs', { r: item.image, tv: 'true'});
        cellPacks.innerHTML = `<a href="${imagesUrl}" class="cell-link" title="Все пакеты образа">${item.packs_count}</a> / <a href="${vulnImagesUrl}" class="cell-link" title="Уязвимые пакеты образа">${item.vuln_packs_count}</a>`;
        
        // 2. CVSS
        const cellCvss = row.insertCell(1);
        cellCvss.style.backgroundColor = setColoreCVSS(Number(item.cvss),Number(num_cvss));
        const cvssUrl = buildUrlWithUniqueParams('/images', { mc: item.cvss });
        cellCvss.innerHTML = `<a href="${cvssUrl}" class="cell-link">${item.cvss}</a>`;
        
        // 3. EPSS
        const cellEpss = row.insertCell(2);
        cellEpss.style.backgroundColor = setColoreEPSS(Number(item.epss),Number(num_epss));
        const epssUrl = buildUrlWithUniqueParams('/images', { me: item.epss });
        cellEpss.innerHTML = `<a href="${epssUrl}" class="cell-link">${item.epss}%</a>`;
        
        // 4. Образ
        const cellImage = row.insertCell(3);
        const imageUrl = buildUrlWithUniqueParams('/images', { img: item.image });
        cellImage.innerHTML = `<a href="${imageUrl}" class="cell-link">${item.image}</a>`;
        
        // 5. Хэш
        const cellHash = row.insertCell(4);
        const hashUrl = buildUrlWithUniqueParams('/images', { h: item.hash });
        cellHash.innerHTML = `<a href="${hashUrl}" class="cell-link">${item.hash}</a>`;

        // 6. Серверы 
        const cellServ = row.insertCell(5);
        const servUrl = buildUrlWithUniqueParams('/hosts', { r: item.image}); // было item.host
        cellServ.innerHTML = `<a href="${servUrl}" class="cell-link">${item.servers}</a>`; // показываем servers как есть

        // 7. Время сканирования
        const cellTime = row.insertCell(6);
        const timeUrl = buildUrlWithUniqueParams('/images', { t: item.time });
        cellTime.innerHTML = `<a href="${timeUrl}" class="cell-link">${item.time}</a>`;
    });
    
    // обновить счетчик записей
    const totalRecords = window.totalCount || '0';
    document.getElementById('recordsCount').innerText = `Всего записей: ${totalRecords}`;
}


// инициализация страницы
async function init() {
    initSearchFieldsFromUrl();
    
    // Инициализируем обработчики поиска
    initSearchHandlers();

    await renderTable();
    // добавим дополнительный стиль для сообщения с форматированием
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
        }
        .nav-btn.active {
            transform: scale(0.96);
            background: #007acc;
        }
    `;
    document.head.appendChild(extraStyle);
}

init();

// Добавьте этот код в ваш файл tabletop.js или в отдельный файл сортировки

// Функция для обновления параметра oo в URL и перезагрузки данных
function applyServerSort(columnIndex, defaultDirection = 'asc') {
    // columnIndex соответствует номеру колонки в SELECT на сервере (1-based)
    // Направление: положительное oo = ASC, отрицательное = DESC
    
    const urlParams = new URLSearchParams(window.location.search);
    let currentOo = parseInt(urlParams.get('oo')) || 0;
    
    let newOo;
    
    // Если кликнули на ту же колонку - меняем направление
    if (Math.abs(currentOo) === columnIndex) {
        newOo = -currentOo; // Инвертируем знак
    } else {
        // Новая колонка - устанавливаем переданное направление
        newOo = defaultDirection === 'asc' ? columnIndex : -columnIndex;
    }
    
    // Обновляем URL параметр
    urlParams.set('oo', newOo);
    
    // Сохраняем в историю и перезагружаем страницу/данные
    const newUrl = `${window.location.pathname}?${urlParams.toString()}`;
    window.history.pushState({}, '', newUrl);
    
    // Перезагружаем данные таблицы
    renderTable();
}

// Функция для инициализации сортировки на клиенте
function initServerSideSorting() {
    const headers = document.querySelectorAll('#mainAuditTable th.sortable');
    const urlParams = new URLSearchParams(window.location.search);
    const currentOo = parseInt(urlParams.get('oo')) || 0;
    
    headers.forEach(th => {
        const columnIndex = parseInt(th.dataset.columnIndex);
        const defaultDirection = th.dataset.defaultDirection || 'asc';
        
        // Добавляем индикатор текущей сортировки
        if (Math.abs(currentOo) === columnIndex) {
            th.classList.add(currentOo > 0 ? 'sort-asc' : 'sort-desc');
        }
        
        // Добавляем обработчик клика
        th.addEventListener('click', () => {
            applyServerSort(columnIndex, defaultDirection);
        });
        
        // Добавляем визуальный индикатор сортировки
        const indicator = document.createElement('span');
        indicator.className = 'sort-indicator';
        th.appendChild(indicator);
    });
}

// Модифицируем функцию renderTable для сохранения параметров сортировки
const originalRenderTable = renderTable;
renderTable = async function() {
    await originalRenderTable();
    
    // После отрисовки обновляем индикаторы сортировки в заголовках
    const urlParams = new URLSearchParams(window.location.search);
    const currentOo = parseInt(urlParams.get('oo')) || 0;
    
    const headers = document.querySelectorAll('#mainAuditTable th.sortable');
    headers.forEach(th => {
        const columnIndex = parseInt(th.dataset.columnIndex);
        th.classList.remove('sort-asc', 'sort-desc');
        
        if (Math.abs(currentOo) === columnIndex) {
            th.classList.add(currentOo > 0 ? 'sort-asc' : 'sort-desc');
        }
    });
};

// Обновляем HTML заголовков таблицы
function updateTableHeaders() {
    const theadRow = document.querySelector('#mainAuditTable thead tr');
    if (!theadRow) return;
    
    // Очищаем существующие заголовки
    theadRow.innerHTML = '';
    
    // Создаем новые заголовки с правильными атрибутами
    const headers = [
        { text: 'Серверы', sortable: false },
        { text: 'CVSS', sortable: true, columnIndex: 1, defaultDirection: 'desc' },
        { text: 'EPSS', sortable: true, columnIndex: 2, defaultDirection: 'desc' },
        { text: 'Образы', sortable: true, columnIndex: 3 },
        { text: 'Хэши', sortable: true, columnIndex: 4 },
        { text: 'Пакеты', sortable: false },
        { text: 'Время сканирования', sortable: true, columnIndex: 6 },
    ];
    
    headers.forEach(header => {
        const th = document.createElement('th');
        th.textContent = header.text;
        
        if (header.sortable) {
            th.className = 'sortable';
            th.dataset.columnIndex = header.columnIndex;
            if (header.defaultDirection) {
                th.dataset.defaultDirection = header.defaultDirection;
            }
        }
        
        theadRow.appendChild(th);
    });
}

// Инициализация при загрузке страницы
document.addEventListener('DOMContentLoaded', () => {
    updateTableHeaders();
    initServerSideSorting();
});

// Добавьте стили для сортировки
const sortStyles = document.createElement('style');
sortStyles.textContent = `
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
document.head.appendChild(sortStyles);