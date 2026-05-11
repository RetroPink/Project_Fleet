/*function updateRecordsCount() {
    const rows = document.querySelectorAll('#dynamicTableBody tr').length;
    document.getElementById('recordsCount').innerText = `Всего записей: ${rows}`;
}*/

function openServer(search_param=[]) {
    window.location.href = "/hosts";
}

function openImage(search_param=[]) {
    window.location.href = "/images";
}

function openPack(search_param=[]) {
    window.location.href = "/packs";
}

function openVul(search_param=[]) {
    window.location.href = "/vulns";
}

function openAdmin(search_param=[]) {
    window.location.href = "/admin";
}

// обработчики для верхних кнопок (серверы, образы, пакеты, уязвимости, настройки)
function setupTopButtons() {
    const buttons = document.querySelectorAll('.nav-btn');
    buttons.forEach(button => {
        button.addEventListener('click', function() {
            const href = this.getAttribute('data-href');
            switch(href) {
            case '/hosts':
                console.log('Серверы');
                openServer();
                break;
            case '/images':
                console.log('Образы');
                openImage();
                break;
            case '/packs':
                console.log('Пакеты');
                openPack();
                break;
            case '/vuls':
                console.log('Уязвимости');
                openVul();
                break;
            case '/admin':
                console.log('Настройки');
                openAdmin();
                break;
            default:
                console.log('Неизвестная страница');
        }
        });
    });
}

setupTopButtons();