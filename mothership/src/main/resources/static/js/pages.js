function renderPageNum() {
    const urlParams = new URLSearchParams(window.location.search);
    const page = urlParams.get('p') || '1';
    
    const pageInfo = document.getElementById('pageInfo');
    pageInfo.innerHTML = 'Страница ' + page;
}

function getCurrentPage() {
    const urlParams = new URLSearchParams(window.location.search);
    return parseInt(urlParams.get('p')) || 1;
}

function goToPage(pageNum) {
    const url = new URL(window.location);
    url.searchParams.set('p', pageNum);
    window.location.href = url.toString();
}

function setupPageButtons() {
    const currentPage = getCurrentPage();
    
    document.getElementById('firstPage').addEventListener('click', () => {
        goToPage(1);
    });
    
    document.getElementById('prevPage').addEventListener('click', () => {
        if (currentPage > 1) {
            goToPage(currentPage - 1);
        }
    });
    
    document.getElementById('nextPage').addEventListener('click', () => {
        // Ждем пока totalCount будет доступен
        const checkAndNavigate = () => {
            if (window.totalCount !== undefined) {
                const params = new URLSearchParams(window.location.search);
                const size = params.get('s') || 100;
                const totalPages = Math.ceil(window.totalCount / size)
                if (currentPage < totalPages) {
                    goToPage(currentPage + 1);
                }
            } else {
                setTimeout(checkAndNavigate, 100);
            }
        };
        checkAndNavigate();
    });
    
    document.getElementById('lastPage').addEventListener('click', () => {
        const checkAndNavigate = () => {
            if (window.totalCount !== undefined) {
                const params = new URLSearchParams(window.location.search);
                const size = params.get('s') || 100;
                const totalPages = Math.ceil(window.totalCount / size)
                goToPage(totalPages);
            } else {
                setTimeout(checkAndNavigate, 100);
            }
        };
        checkAndNavigate();
    });
}

// Ждем загрузки totalCount перед инициализацией
function waitForTotalCount(callback) {
    if (window.totalCount !== undefined) {
        callback();
    } else {
        setTimeout(() => waitForTotalCount(callback), 100);
    }
}

function initPage() {
    renderPageNum();
    setupPageButtons();
    
    // Обновляем информацию о страницах когда данные загрузятся
    waitForTotalCount(() => {
        updatePageInfo();
        console.log('Total count loaded:', window.totalCount);
    });
}

function updatePageInfo() {
    const currentPage = getCurrentPage();
    const params = new URLSearchParams(window.location.search);
    const size = params.get('s') || 100;
    const totalPages = Math.ceil(window.totalCount / size);
    const pageInfo = document.getElementById('pageInfo');
    if (pageInfo) {
        pageInfo.innerHTML = `Страница ${currentPage} из ${totalPages}`;
    }
}

initPage();