// Загрузка файла
async function loadFile(fileName) {
    try {
        const response = await fetch(`/web/api/admin_file/load?f=${fileName}`);
        
        if (!response.ok) {
            throw new Error(`Ошибка: ${response.status}`);
        }
        
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = fileName;
        document.body.appendChild(a);
        a.click();
        
        window.URL.revokeObjectURL(url);
        a.remove();
        
    } catch (error) {
        console.error('Ошибка загрузки:', error);
    }
}

// Загрузка файла на сервер
async function uploadFile(inputFileName, shouldReload = false) {
    const fileInput = document.querySelector(`input[type="file"][name="${inputFileName}"]`);
    
    if (!fileInput) {
        console.error('Элемент не найден для name:', inputFileName);
        alert('Ошибка: поле для загрузки файла не найдено');
        return;
    }
    
    const file = fileInput.files[0];
    
    if (!file) {
        alert('Выберите файл для загрузки');
        return;
    }
    
    const formData = new FormData();
    formData.append('file', file);
    
    try {
        const response = await fetch('/web/api/admin_file/save', {
            method: 'POST',
            body: formData
        });
        
        if (response.ok) {
            const result = await response.json();
            alert(result.message || 'Файл успешно загружен');
            console.log('Результат:', result);
            fileInput.value = '';
            if (shouldReload) {
                location.reload();
            }
        } else {
            const errorResult = await response.json();
            throw new Error(errorResult.message || 'Ошибка загрузки');
        }
    } catch (error) {
        console.error('Ошибка:', error);
        alert('Ошибка при загрузке файла: ' + error.message);
    }
}

// Отправка CVSS
async function uploadCvss() {
    const cvssInput = document.querySelector('input[name="set-cvss"]');
    const value = parseFloat(cvssInput.value);
    
    if (isNaN(value)) {
        alert('Введите корректное числовое значение CVSS');
        return;
    }
    
    try {
        const response = await fetch('/web/api/admin/set_cvss', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(value)
        });
        
        if (response.ok) {
            alert(`CVSS успешно установлен: ${value}`);
            loadSeverityValues(); // Обновляем отображение
        } else {
            throw new Error('Ошибка установки CVSS');
        }
    } catch (error) {
        console.error('Ошибка:', error);
        alert('Ошибка при установке CVSS: ' + error.message);
    }
}

// Отправка EPSS
async function uploadEpss() {
    const epssInput = document.querySelector('input[name="set-epss"]');
    const value = parseFloat(epssInput.value);
    
    if (isNaN(value)) {
        alert('Введите корректное числовое значение EPSS');
        return;
    }
    
    try {
        const response = await fetch('/web/api/admin/set_epss', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(value)
        });
        
        if (response.ok) {
            alert(`EPSS успешно установлен: ${value}`);
            loadSeverityValues(); // Обновляем отображение
        } else {
            throw new Error('Ошибка установки EPSS');
        }
    } catch (error) {
        console.error('Ошибка:', error);
        alert('Ошибка при установке EPSS: ' + error.message);
    }
}

// Загрузка текущих значений CVSS и EPSS
async function loadSeverityValues() {
    try {
        // Загружаем оба значения параллельно
        const [cvssResponse, epssResponse] = await Promise.all([
            fetch('/web/api/get_cvss'),
            fetch('/web/api/get_epss')
        ]);
        
        let cvss = null;
        let epss = null;
        
        if (cvssResponse.ok) {
            cvss = await cvssResponse.json();
        }
        
        if (epssResponse.ok) {
            epss = await epssResponse.json();
        }
        
        // Обновляем заголовок секции
        const titleH3 = document.querySelector('.severity .title-h3');
        if (titleH3) {
            titleH3.textContent = `Параметры критичности CVSS: ${cvss !== null ? cvss : '—'} EPSS: ${epss !== null ? epss : '—'}`;
        }
        
        // Заполняем поля ввода текущими значениями
        const cvssInput = document.querySelector('input[name="set-cvss"]');
        const epssInput = document.querySelector('input[name="set-epss"]');
        
        if (cvssInput && cvss !== null) {
            cvssInput.value = cvss;
        }
        
        if (epssInput && epss !== null) {
            epssInput.value = epss;
        }
        
    } catch (error) {
        console.error('Ошибка загрузки значений severity:', error);
    }
}

// Health Check функции
function buildHealthCheck(lines) {
    const container = document.getElementById('health-groups');
    const healthBlock = document.querySelector('.health-check');
    
    if (!healthBlock || !container) {
        console.error('Не найдены элементы .health-check или #health-groups');
        return;
    }
    
    const title = healthBlock.querySelector('.title-h3');
    
    if (!lines || lines.length === 0) {
        if (title) title.style.display = 'none';
        container.innerHTML = '';
        return;
    }
    
    if (title) title.style.display = 'block';
    
    const groups = {};
    
    function parseLine(line) {
        const parts = line.split('::');
        return {
            parent: parts[0],
            parentIp: parts[1],
            childIp: parts[3]
        };
    }
    
    lines.forEach(line => {
        const data = parseLine(line);
        const key = `${data.parent}::${data.parentIp}`;
        if (!groups[key]) {
            groups[key] = { parent: data.parent, parentIp: data.parentIp, children: [] };
        }
        groups[key].children.push(data.childIp);
    });
    
    container.innerHTML = '';
    
    Object.values(groups).forEach(group => {
        const childrenHTML = group.children.map(ip => `
            <div class="health-child">
                <span>${ip}</span>
                <span class="status">⏳</span>
                <button onclick="checkChild('${ip}', this)">Проверить</button>
            </div>
        `).join('');
        
        container.innerHTML += `
            <div class="health-group">
                <div class="health-parent">
                    <span>${group.parent} ${group.parentIp}</span>
                    <span class="status">⏳</span>
                    <button onclick="checkParent('${group.parentIp}', this)">Проверить</button>
                </div>
                <div class="health-children">${childrenHTML}</div>
            </div>
        `;
    });
}

// Вспомогательные функции для health check (заглушки)
async function checkParent(ip, button) {
    console.log('Проверка родителя:', ip);
    // Здесь будет логика проверки
}

async function checkChild(ip, button) {
    console.log('Проверка ребенка:', ip);
    // Здесь будет логика проверки
}

// Инициализация после загрузки DOM
document.addEventListener('DOMContentLoaded', () => {
    // Кнопки загрузки файлов
    const btnHosts = document.getElementById('load-hosts2client');
    if (btnHosts) btnHosts.addEventListener('click', () => loadFile("hosts.txt"));

    const btnRout = document.getElementById('load-routing2client');
    if (btnRout) btnRout.addEventListener('click', () => loadFile("routing.txt"));

    const btnLoadHosts = document.getElementById('upload-host2server');
    if (btnLoadHosts) btnLoadHosts.addEventListener('click', () => uploadFile("file-hosts"));

    const btnLoadRout = document.getElementById('upload-routing2server');
    if (btnLoadRout) btnLoadRout.addEventListener('click', () => uploadFile("file-routing"));

    // Кнопки CVSS и EPSS
    const btnSetCvss = document.getElementById('btn-set-cvss');
    if (btnSetCvss) btnSetCvss.addEventListener('click', uploadCvss);

    const btnSetEpss = document.getElementById('btn-set-epss');
    if (btnSetEpss) btnSetEpss.addEventListener('click', uploadEpss);

    // Загрузка health-dashboard
    fetch('/web/api/admin/health-dashboard')
        .then(r => {
            if (!r.ok) throw new Error('Ошибка загрузки');
            return r.text();
        })
        .then(text => {
            const lines = text.split('\n').filter(l => l.trim());
            buildHealthCheck(lines);
        })
        .catch(err => {
            console.error('Ошибка загрузки health-dashboard:', err);
            buildHealthCheck([]);
        });

    // Загрузка текущих значений severity
    loadSeverityValues();
});