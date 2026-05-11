// Функция для безопасного добавления параметра к существующим
function addParamToUrl(baseParams, paramName, paramValue) {
    const params = new URLSearchParams(baseParams);
    
    // Удаляем параметр если он уже существует
    if (params.has(paramName)) {
        params.delete(paramName);
    }
    
    // Добавляем новое значение
    params.append(paramName, paramValue);
    
    return params;
}

function getUniqueUrlParams(urlString = window.location.search) {
    const originalParams = new URLSearchParams(urlString);
    const uniqueParams = new URLSearchParams();
    const seenKeys = new Set();
    
    // Проходим по всем параметрам и сохраняем только первое вхождение каждого ключа
    for (const [key, value] of originalParams.entries()) {
        if (!seenKeys.has(key)) {
            uniqueParams.append(key, value);
            seenKeys.add(key);
        }
    }
    
    return uniqueParams;
}

// Функция для создания URL с параметрами без дубликатов
function buildUrlWithUniqueParams(basePath, additionalParams = {}) {
    const currentParams = getUniqueUrlParams();
    const finalParams = new URLSearchParams(currentParams);
    
    // Добавляем или обновляем дополнительные параметры
    for (const [key, value] of Object.entries(additionalParams)) {
        if (finalParams.has(key)) {
            finalParams.set(key, value);
        } else {
            finalParams.append(key, value);
        }
    }
    
    const queryString = finalParams.toString();
    return queryString ? `${basePath}?${queryString}` : basePath;
}
