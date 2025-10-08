// 先抓取所有 table 的標題資訊
let tableInfo = {};

for (let tableIndex = 3; tableIndex < 100; tableIndex++) {
    try {
        let severityNode = document.evaluate(
            `/html/body/table[${tableIndex}]/tbody/tr[1]/th[1]/div`,
            document,
            null,
            XPathResult.FIRST_ORDERED_NODE_TYPE,
            null
        ).singleNodeValue;
        
        let titleNode = document.evaluate(
            `/html/body/table[${tableIndex}]/tbody/tr[1]/th[2]`,
            document,
            null,
            XPathResult.FIRST_ORDERED_NODE_TYPE,
            null
        ).singleNodeValue;
        
        if (!severityNode || !titleNode) break;
        
        let severity = severityNode.textContent.trim();
        let title = titleNode.textContent.trim();
        
        // 抓取 Description (固定在 tr[2])
        let description = null;
        try {
            let descNode = document.evaluate(
                `/html/body/table[${tableIndex}]/tbody/tr[2]/td[2]`,
                document,
                null,
                XPathResult.FIRST_ORDERED_NODE_TYPE,
                null
            ).singleNodeValue;
            
            if (descNode) {
                description = descNode.textContent.trim();
            }
        } catch (e) {
            // Description 可能不存在
        }
        
        tableInfo[tableIndex] = {
            severity: severity,
            title: title,
            description: description
        };
        
        console.log(`Table[${tableIndex}]: ${severity} - ${title}`);
        if (description) {
            console.log(`  Description: ${description.substring(0, 50)}...`);
        }
    } catch (e) {
        break;  // 沒有更多 table 了
    }
}

// 收集所有資料 (從 tr[3] 開始)
let rawData = [];

for (let [tableIndex, info] of Object.entries(tableInfo)) {
    let errorCount = 0;
    
    for (let rowIndex = 3; rowIndex < 1000; rowIndex++) {  // 從 tr[3] 開始
        if (errorCount >= 3) break;
        
        try {
            let fieldNode = document.evaluate(
                `/html/body/table[${tableIndex}]/tbody/tr[${rowIndex}]/td[1]`,
                document,
                null,
                XPathResult.FIRST_ORDERED_NODE_TYPE,
                null
            ).singleNodeValue;
            
            let valueNode = document.evaluate(
                `/html/body/table[${tableIndex}]/tbody/tr[${rowIndex}]/td[2]`,
                document,
                null,
                XPathResult.FIRST_ORDERED_NODE_TYPE,
                null
            ).singleNodeValue;
            
            if (!fieldNode || !valueNode) {
                errorCount++;
                continue;
            }
            
            let fieldName = fieldNode.textContent.trim();
            let fieldValue = valueNode.textContent.trim();
            
            rawData.push({
                severity: info.severity,
                title: info.title,
                description: info.description,
                fieldName: fieldName,
                fieldValue: fieldValue
            });
            
            errorCount = 0;
        } catch (e) {
            errorCount++;
        }
    }
}

console.log(`\n✓ 總共抓取 ${rawData.length} 筆資料`);

// 解析成結構化資料
let vulnerabilityData = {};
let contentFields = new Set(['方法', 'Parameter', '攻擊', 'Evidence', 'Other Info']);

try {
    for (let item of rawData) {
        let { severity, title, description, fieldName, fieldValue } = item;
        
        // 確保 severity 層級存在
        if (!vulnerabilityData[severity]) {
            vulnerabilityData[severity] = [];
        }
        
        // 檢查是否已有此 title
        let titleItem = null;
        for (let obj of vulnerabilityData[severity]) {
            if (title in obj) {
                titleItem = obj[title];
                break;
            }
        }
        
        // 如果沒有,建立新的 title
        if (!titleItem) {
            titleItem = {
                Description: description,
                instances: []
            };
            vulnerabilityData[severity].push({ [title]: titleItem });
        }
        
        // 遇到 URL 時,新增一個實例
        if (fieldName === 'URL') {
            titleItem.instances.push({
                URL: fieldValue,
                content: {}
            });
        }
        // 填入其他資料到最後一個實例
        else {
            if (titleItem.instances.length > 0) {
                let lastInstance = titleItem.instances[titleItem.instances.length - 1];
                
                if (contentFields.has(fieldName)) {
                    lastInstance.content[fieldName] = fieldValue;
                } else {
                    lastInstance[fieldName] = fieldValue;
                }
            }
        }
    }
} catch (e) {
    console.error(`解析錯誤: ${e}`);
}

// 印出 JSON
console.log('\n--- JSON 資料 ---');
console.log(JSON.stringify(vulnerabilityData, null, 2));
console.log(`\n✓ 解析出 ${Object.keys(vulnerabilityData).length} 個嚴重等級`);
for (let severity in vulnerabilityData) {
    console.log(`  - ${severity}: ${vulnerabilityData[severity].length} 個漏洞類型`);
}

// 下載 JSON 檔案
let jsonString = JSON.stringify(vulnerabilityData, null, 2);
let blob = new Blob([jsonString], { type: 'application/json;charset=utf-8' });
let downloadUrl = URL.createObjectURL(blob);
let downloadLink = document.createElement('a');
let timestamp = new Date().toISOString().slice(0, 19).replace(/[-:]/g, '');

downloadLink.href = downloadUrl;
downloadLink.download = `security_report_${timestamp}.json`;
downloadLink.click();

URL.revokeObjectURL(downloadUrl);
console.log(`\n✓ 已下載 security_report_${timestamp}.json`);