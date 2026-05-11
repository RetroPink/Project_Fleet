function setColoreCVSS(num, ref) {
    let r, g;
    
    if (num <= ref) {
        // От зеленого (num=0) к желтому (num=ref)
        let ratio = num / ref;                         // 0 → 1
        g = 255;
        r = Math.floor(255 * ratio);
    } else {
        // От желтого (num=ref) к красному (num=10)
        let ratio = (num - ref) / (10 - ref);          // 0 → 1
        r = 255;
        g = Math.floor(255 * (1 - ratio));
    }
    console.log(`rgb(${r}, ${g}, 0)`);
    return `rgb(${r}, ${g}, 0)`;
}

function setColoreEPSS(num, ref) {
    let r, g;
    
    if (num <= ref) {
        // От зеленого (num=0) к желтому (num=ref)
        let ratio = num / ref;                         // 0 → 1
        g = 255;
        r = Math.floor(255 * ratio);
    } else {
        // От желтого (num=ref) к красному (num=100)
        let ratio = (num - ref) / (100 - ref);         // 0 → 1
        r = 255;
        g = Math.floor(255 * (1 - ratio));
    }
    console.log(`rgb(${r}, ${g}, 0)`);
    return `rgb(${r}, ${g}, 0)`;
}