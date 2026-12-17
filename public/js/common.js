const API_BASE_URL = 'http://localhost:8000';

async function authFetch(endpoint, options = {}) {
    const token = localStorage.getItem('jwt_token');
    if (!token) {
        alert('Phiên đăng nhập không tồn tại. Vui lòng đăng nhập lại!');
        localStorage.clear();
        window.location.href = 'login.html';
        throw new Error('Missing JWT');
    }

    const headers = {
        ...(options.headers || {}),
        'Authorization': `Bearer ${token}`
    };

    if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
    }

    const url = endpoint.startsWith('http') ? endpoint : `${API_BASE_URL}${endpoint}`;
    const response = await fetch(url, { ...options, headers });

    const isDecrypt = url.includes('/decrypt');
    if (response.status === 401 && !isDecrypt) {
        alert('Phiên đăng nhập (JWT) đã hết hạn hoặc không hợp lệ!');
        localStorage.clear();
        window.location.href = 'login.html';
        throw new Error('Unauthorized');
    }

    if (response.status === 403) {
        const cloned = response.clone();
        try {
            const err = await cloned.json();
            if (err.detail && err.detail.toLowerCase().includes('khóa')) {
                localStorage.clear();
                window.location.href = 'locked.html';
                throw new Error('Account Blocked');
            }
        } catch (e) {
            if (e.message === 'Account Blocked') throw e;
        }
    }

    return response;
}

function renderSidebar(activePage) {
    const role = localStorage.getItem('role');
    const abacScope = localStorage.getItem('abac_scope') || '[]';
    let patientId = '';
    if (role === 'patient') {
        try {
            const scopes = JSON.parse(abacScope);
            if (scopes.length > 0 && scopes[0] !== 'ALL') patientId = scopes[0];
        } catch (e) {}
    }

    const menu = document.getElementById('dynamicSidebarMenu');
    if (!menu) return;

    let html = '';
    if (role === 'admin') {
        html = `
            <li class="nav-item"><a href="ai-dashboard.html" class="${activePage === 'ai-dashboard' ? 'active' : ''}">Giám sát AI</a></li>
            <li class="nav-item"><a href="admin-users.html" class="${activePage === 'admin-users' ? 'active' : ''}">Quản lý Tài khoản</a></li>
            <li class="nav-item"><a href="appointments.html" class="${activePage === 'appointments' ? 'active' : ''}">Quản lý Lịch hẹn</a></li>
            <li class="nav-item"><a href="patients.html" class="${activePage === 'patients' ? 'active' : ''}">Tra cứu Hồ sơ</a></li>
            <li class="nav-item"><a href="add-patient.html" class="${activePage === 'add-patient' ? 'active' : ''}">Thêm Bệnh nhân</a></li>
        `;
    } else {
        html = `<li class="nav-item"><a href="dashboard.html" class="${activePage === 'dashboard' ? 'active' : ''}">Tổng quan</a></li>`;
        if (role === 'patient') {
            html += `
                <li class="nav-item"><a href="appointments.html" class="${activePage === 'appointments' ? 'active' : ''}">Đặt lịch khám</a></li>
                <li class="nav-item"><a href="patient-detail.html?id=${patientId}" class="${activePage === 'detail' ? 'active' : ''}">Hồ sơ của tôi</a></li>
            `;
        } else if (role === 'doctor') {
            html += `
                <li class="nav-item"><a href="doctor-workspace.html" class="${activePage === 'workspace' ? 'active' : ''}">Không gian Bác sĩ</a></li>
                <li class="nav-item"><a href="logs.html" class="${activePage === 'logs' ? 'active' : ''}">Nhật ký truy cập</a></li>
            `;
        } else if (role === 'receptionist') {
            html += `
                <li class="nav-item"><a href="appointments.html" class="${activePage === 'appointments' ? 'active' : ''}">Quản lý Lịch hẹn</a></li>
                <li class="nav-item"><a href="patients.html" class="${activePage === 'patients' ? 'active' : ''}">Tra cứu Hồ sơ</a></li>
                <li class="nav-item"><a href="add-patient.html" class="${activePage === 'add-patient' ? 'active' : ''}">Thêm Bệnh nhân</a></li>
            `;
        } else if (role === 'orderly' || role === 'nurse') {
            html += `
                <li class="nav-item"><a href="appointments.html" class="${activePage === 'appointments' ? 'active' : ''}">Danh sách Check-in</a></li>
                <li class="nav-item"><a href="patients.html" class="${activePage === 'patients' ? 'active' : ''}">Danh sách Bệnh án</a></li>
            `;
        }
    }
    menu.innerHTML = html;
}

function getAppointmentStatusBadge(status) {
    const map = {
        pending: `<span class="badge-status" style="background:#FEF08A;color:#854D0E;">Đang chờ</span>`,
        checked_in: `<span class="badge-status" style="background:#DBEAFE;color:#1E40AF;">Đã Check-in</span>`,
        triage: `<span class="badge-status" style="background:#E0E7FF;color:#3730A3;">Đã đo sinh hiệu</span>`,
        testing: `<span class="badge-status" style="background:#FCE7F3;color:#9D174D;">Đang xét nghiệm</span>`,
        completed: `<span class="badge-status" style="background:#D1FAE5;color:#065F46;">Đã khám (Chờ thuốc)</span>`,
        dispensed: `<span class="badge-status" style="background:#BBF7D0;color:#166534;">Hoàn tất</span>`
    };
    return map[status] || `<span class="badge-status" style="background:#F1F5F9;color:#475569;">${status}</span>`;
}

async function logout() {
    const username = localStorage.getItem('username');
    if (username) {
        try {
            await fetch(`${API_BASE_URL}/logout`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username })
            });
        } catch (e) {}
    }
    localStorage.clear();
    window.location.href = 'login.html';
}