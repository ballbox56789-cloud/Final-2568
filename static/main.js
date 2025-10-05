async function toggleIP(ip, button) {
    const res = await fetch("/api/toggle_block", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
    });
    const data = await res.json();
    if (data.success) {
        // update row
        const row = button.closest("tr");
        const blockedCell = row.querySelector(".blocked");
        if (blockedCell.textContent === "Yes") {
            blockedCell.textContent = "No";
            button.textContent = "Block";
        } else {
            blockedCell.textContent = "Yes";
            button.textContent = "Unblock";
        }
        alert(`IP ${ip} status changed!`);
    } else {
        alert(`Error: ${data.message}`);
    }
}

// attach event
document.querySelectorAll(".toggle-btn").forEach(btn => {
    btn.addEventListener("click", e => {
        const ip = btn.closest("tr").dataset.ip;
        toggleIP(ip, btn);
    });
});

// optional: refresh table every 10s
async function refreshTable() {
    const res = await fetch("/api/refresh");
    const rows = await res.json();
    const tbody = document.getElementById("ip-table");
    tbody.innerHTML = "";
    rows.forEach(r => {
        const tr = document.createElement("tr");
        tr.dataset.ip = r.ip;
        tr.innerHTML = `
            <td>${r.ip}</td>
            <td>${r.reason}</td>
            <td>${r.risk}</td>
            <td class="blocked">${r.blocked ? "Yes" : "No"}</td>
            <td>${r.first_seen}</td>
            <td>${r.last_seen}</td>
            <td>${r.source_host}</td>
            <td>${r.occurrences}</td>
            <td><button class="toggle-btn">${r.blocked ? "Unblock" : "Block"}</button></td>
        `;
        tbody.appendChild(tr);
        tr.querySelector(".toggle-btn").addEventListener("click", e => toggleIP(r.ip, tr.querySelector(".toggle-btn")));
    });
}
setInterval(refreshTable, 10000);
