from fastapi import FastAPI, APIRouter, HTTPException, Depends, File, UploadFile, status, Form
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, EmailStr
from typing import List, Optional, Dict, Any
import uuid
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from jose import JWTError, jwt
import json
import pandas as pd
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.colors import Color, HexColor
from reportlab.lib.units import inch
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from io import BytesIO
from fastapi.responses import StreamingResponse
import tempfile

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Security
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()
SECRET_KEY = os.environ.get("SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Create the main app
app = FastAPI(title="LCA Dashboard API")
api_router = APIRouter(prefix="/api")

# --- MODELS ---

class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    email: EmailStr
    full_name: str
    company_id: str
    role: str = "user"
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserCreate(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    company_name: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class Company(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    industry: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    category: str
    company_id: str
    raw_material_input: float
    recycled_input_percentage: float
    energy_use: float  # kWh/ton
    transport_mode: str
    transport_distance: float  # km
    water_use: float  # liters
    waste_generated: float
    end_of_life_recycled: float  # percentage
    end_of_life_reused: float  # percentage
    end_of_life_disposed: float  # percentage
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ProductCreate(BaseModel):
    name: str
    category: str
    raw_material_input: float
    recycled_input_percentage: float
    energy_use: float
    transport_mode: str
    transport_distance: float
    water_use: float
    waste_generated: float
    end_of_life_recycled: float
    end_of_life_reused: float
    end_of_life_disposed: float

class Report(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_id: str
    product_id: Optional[str] = None
    report_type: str
    title: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    email: Optional[str] = None

# --- UTILITY FUNCTIONS ---

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        token = credentials.credentials
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise credentials_exception
        token_data = TokenData(email=email)
    except JWTError:
        raise credentials_exception
    
    user = await db.users.find_one({"email": token_data.email})
    if user is None:
        raise credentials_exception
    return User(**user)

def calculate_co2_emissions(product: dict) -> float:
    # Simple CO2 calculation based on energy use and transport
    base_emission = product["energy_use"] * 0.5  # kg CO2 per kWh
    transport_emission = product["transport_distance"] * 0.1  # kg CO2 per km
    total = base_emission + transport_emission
    return round(total / 1000, 2)  # convert to tons

def calculate_circularity_score(product: dict) -> float:
    # Calculate circularity score based on recycled input and end-of-life treatment
    recycled_input_score = product["recycled_input_percentage"] * 0.4
    end_of_life_score = (product["end_of_life_recycled"] + product["end_of_life_reused"]) * 0.6
    return round(recycled_input_score + end_of_life_score, 1)

# --- AUTHENTICATION ENDPOINTS ---

@api_router.post("/auth/register", response_model=User)
async def register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"email": user_data.email})
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    # Create company first
    company = Company(name=user_data.company_name, industry="Manufacturing")
    await db.companies.insert_one(company.dict())
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user = User(
        email=user_data.email,
        full_name=user_data.full_name,
        company_id=company.id
    )
    user_dict = user.dict()
    user_dict["password_hash"] = hashed_password
    
    await db.users.insert_one(user_dict)
    return user

@api_router.post("/auth/login", response_model=Token)
async def login(user_data: UserLogin):
    user = await db.users.find_one({"email": user_data.email})
    if not user or not verify_password(user_data.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user["email"]}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.get("/auth/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user

# --- PRODUCT ENDPOINTS ---

@api_router.post("/products", response_model=Product)
async def create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    product = Product(**product_data.dict(), company_id=current_user.company_id)
    await db.products.insert_one(product.dict())
    return product

@api_router.get("/products", response_model=List[Product])
async def get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find({"company_id": current_user.company_id}).to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
async def get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id, "company_id": current_user.company_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

@api_router.post("/products/upload")
async def upload_products(file: UploadFile = File(...), current_user: User = Depends(get_current_user)):
    if not file.filename.endswith(('.csv', '.xlsx')):
        raise HTTPException(status_code=400, detail="Only CSV and Excel files are supported")
    
    try:
        content = await file.read()
        if file.filename.endswith('.csv'):
            df = pd.read_csv(BytesIO(content))
        else:
            df = pd.read_excel(BytesIO(content))
        
        products_created = 0
        for _, row in df.iterrows():
            product_data = {
                "name": str(row.get("name", "")),
                "category": str(row.get("category", "")),
                "raw_material_input": float(row.get("raw_material_input", 0)),
                "recycled_input_percentage": float(row.get("recycled_input_percentage", 0)),
                "energy_use": float(row.get("energy_use", 0)),
                "transport_mode": str(row.get("transport_mode", "")),
                "transport_distance": float(row.get("transport_distance", 0)),
                "water_use": float(row.get("water_use", 0)),
                "waste_generated": float(row.get("waste_generated", 0)),
                "end_of_life_recycled": float(row.get("end_of_life_recycled", 0)),
                "end_of_life_reused": float(row.get("end_of_life_reused", 0)),
                "end_of_life_disposed": float(row.get("end_of_life_disposed", 0))
            }
            
            product = Product(**product_data, company_id=current_user.company_id)
            await db.products.insert_one(product.dict())
            products_created += 1
        
        return {"message": f"Successfully uploaded {products_created} products"}
    
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error processing file: {str(e)}")

# --- DASHBOARD ENDPOINTS ---

@api_router.get("/dashboard/kpis")
async def get_dashboard_kpis(product_id: Optional[str] = None, current_user: User = Depends(get_current_user)):
    query = {"company_id": current_user.company_id}
    if product_id:
        query["id"] = product_id
    
    products = await db.products.find(query).to_list(1000)
    
    if not products:
        return {
            "total_energy": 0,
            "total_co2": 0,
            "total_water": 0,
            "total_transport": 0,
            "avg_circularity": 0
        }
    
    total_energy = sum(p["energy_use"] for p in products)
    total_co2 = sum(calculate_co2_emissions(p) for p in products)
    total_water = sum(p["water_use"] for p in products)
    total_transport = sum(p["transport_distance"] for p in products)
    avg_circularity = sum(calculate_circularity_score(p) for p in products) / len(products)
    
    return {
        "total_energy": round(total_energy, 2),
        "total_co2": round(total_co2, 2),
        "total_water": round(total_water, 2),
        "total_transport": round(total_transport, 2),
        "avg_circularity": round(avg_circularity, 1)
    }

@api_router.get("/dashboard/charts")
async def get_dashboard_charts(product_id: Optional[str] = None, current_user: User = Depends(get_current_user)):
    query = {"company_id": current_user.company_id}
    if product_id:
        query["id"] = product_id
    
    products = await db.products.find(query).to_list(1000)
    
    if not products:
        return {
            "linear_vs_circular": [],
            "end_of_life": [],
            "material_flow": []
        }
    
    # Linear vs Circular emissions comparison
    linear_vs_circular = []
    for product in products:
        linear_emissions = calculate_co2_emissions(product)
        circular_emissions = linear_emissions * (1 - product["recycled_input_percentage"] / 100) * 0.7
        linear_vs_circular.append({
            "name": product["name"],
            "linear": round(linear_emissions, 2),
            "circular": round(circular_emissions, 2)
        })
    
    # End of life breakdown
    avg_recycled = sum(p["end_of_life_recycled"] for p in products) / len(products)
    avg_reused = sum(p["end_of_life_reused"] for p in products) / len(products)
    avg_disposed = sum(p["end_of_life_disposed"] for p in products) / len(products)
    
    end_of_life = [
        {"name": "Recycled", "value": round(avg_recycled, 1)},
        {"name": "Reused", "value": round(avg_reused, 1)},
        {"name": "Disposed", "value": round(avg_disposed, 1)}
    ]
    
    # Material flow for Sankey (simplified)
    total_raw = sum(p["raw_material_input"] for p in products)
    total_recycled = sum(p["raw_material_input"] * p["recycled_input_percentage"] / 100 for p in products)
    
    material_flow = [
        {"source": "Raw Materials", "target": "Production", "value": round(total_raw - total_recycled, 2)},
        {"source": "Recycled Materials", "target": "Production", "value": round(total_recycled, 2)},
        {"source": "Production", "target": "Use Phase", "value": round(total_raw, 2)},
        {"source": "Use Phase", "target": "End of Life", "value": round(total_raw, 2)}
    ]
    
    return {
        "linear_vs_circular": linear_vs_circular,
        "end_of_life": end_of_life,
        "material_flow": material_flow
    }

# --- REPORTS ENDPOINTS ---

@api_router.get("/reports", response_model=List[Report])
async def get_reports(current_user: User = Depends(get_current_user)):
    reports = await db.reports.find({"company_id": current_user.company_id}).to_list(1000)
    return [Report(**report) for report in reports]

@api_router.post("/reports/generate/pdf")
async def generate_pdf_report(product_id: Optional[str] = None, current_user: User = Depends(get_current_user)):
    # Get data
    kpis = await get_dashboard_kpis(product_id, current_user)
    
    # Create PDF
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    story = []
    styles = getSampleStyleSheet()
    
    # Title
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Title'],
        fontSize=24,
        spaceAfter=30,
        textColor=HexColor('#2E7D32')
    )
    story.append(Paragraph("Life Cycle Assessment Report", title_style))
    story.append(Spacer(1, 20))
    
    # KPIs Table
    kpi_data = [
        ['KPI', 'Value', 'Unit'],
        ['Total Energy Consumption', str(kpis['total_energy']), 'kWh/ton'],
        ['Total CO₂ Emissions', str(kpis['total_co2']), 'tons'],
        ['Total Water Use', str(kpis['total_water']), 'liters'],
        ['Total Transport Distance', str(kpis['total_transport']), 'km'],
        ['Average Circularity Score', str(kpis['avg_circularity']), '%']
    ]
    
    kpi_table = Table(kpi_data)
    kpi_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), HexColor('#E8F5E8')),
        ('TEXTCOLOR', (0, 0), (-1, 0), HexColor('#2E7D32')),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 12),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), HexColor('#F8F8F8')),
        ('GRID', (0, 0), (-1, -1), 1, HexColor('#CCCCCC'))
    ]))
    
    story.append(kpi_table)
    doc.build(story)
    
    # Save report record
    report = Report(
        company_id=current_user.company_id,
        product_id=product_id,
        report_type="PDF",
        title=f"LCA Report - {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}"
    )
    await db.reports.insert_one(report.dict())
    
    buffer.seek(0)
    return StreamingResponse(
        BytesIO(buffer.read()),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=lca_report.pdf"}
    )

@api_router.post("/reports/generate/excel")
async def generate_excel_report(product_id: Optional[str] = None, current_user: User = Depends(get_current_user)):
    # Get data
    kpis = await get_dashboard_kpis(product_id, current_user)
    query = {"company_id": current_user.company_id}
    if product_id:
        query["id"] = product_id
    products = await db.products.find(query).to_list(1000)
    
    # Create Excel workbook
    wb = Workbook()
    ws = wb.active
    ws.title = "LCA Report"
    
    # Header styling
    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill(start_color="2E7D32", end_color="2E7D32", fill_type="solid")
    center_alignment = Alignment(horizontal="center")
    
    # KPIs section
    ws.merge_cells('A1:C1')
    ws['A1'] = "Life Cycle Assessment - Key Performance Indicators"
    ws['A1'].font = Font(bold=True, size=16)
    ws['A1'].alignment = center_alignment
    
    kpi_headers = ['KPI', 'Value', 'Unit']
    for col, header in enumerate(kpi_headers, 1):
        cell = ws.cell(row=3, column=col, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = center_alignment
    
    kpi_data = [
        ['Total Energy Consumption', kpis['total_energy'], 'kWh/ton'],
        ['Total CO₂ Emissions', kpis['total_co2'], 'tons'],
        ['Total Water Use', kpis['total_water'], 'liters'],
        ['Total Transport Distance', kpis['total_transport'], 'km'],
        ['Average Circularity Score', kpis['avg_circularity'], '%']
    ]
    
    for row, data in enumerate(kpi_data, 4):
        for col, value in enumerate(data, 1):
            ws.cell(row=row, column=col, value=value)
    
    # Products section
    if products:
        ws.cell(row=10, column=1, value="Product Details").font = Font(bold=True, size=14)
        
        product_headers = ['Name', 'Category', 'Energy Use', 'CO₂ Emissions', 'Circularity Score']
        for col, header in enumerate(product_headers, 1):
            cell = ws.cell(row=12, column=col, value=header)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = center_alignment
        
        for row, product in enumerate(products, 13):
            ws.cell(row=row, column=1, value=product['name'])
            ws.cell(row=row, column=2, value=product['category'])
            ws.cell(row=row, column=3, value=product['energy_use'])
            ws.cell(row=row, column=4, value=calculate_co2_emissions(product))
            ws.cell(row=row, column=5, value=calculate_circularity_score(product))
    
    # Auto-adjust column widths
    for column_letter in ['A', 'B', 'C', 'D', 'E']:
        max_length = 0
        for cell in ws[column_letter]:
            try:
                if cell.value and len(str(cell.value)) > max_length:
                    max_length = len(str(cell.value))
            except:
                pass
        adjusted_width = max(max_length + 2, 12)  # Minimum width of 12
        ws.column_dimensions[column_letter].width = adjusted_width
    
    # Save report record
    report = Report(
        company_id=current_user.company_id,
        product_id=product_id,
        report_type="Excel",
        title=f"LCA Report - {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}"
    )
    await db.reports.insert_one(report.dict())
    
    # Save to buffer
    buffer = BytesIO()
    wb.save(buffer)
    buffer.seek(0)
    
    return StreamingResponse(
        BytesIO(buffer.read()),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=lca_report.xlsx"}
    )

# --- SAMPLE DATA ENDPOINT ---

@api_router.post("/sample-data")
async def create_sample_data(current_user: User = Depends(get_current_user)):
    # Create sample products
    sample_products = [
        {
            "name": "Aluminium Can",
            "category": "Aluminium",
            "raw_material_input": 100.0,
            "recycled_input_percentage": 75.0,
            "energy_use": 15.2,
            "transport_mode": "Truck",
            "transport_distance": 250.0,
            "water_use": 500.0,
            "waste_generated": 5.0,
            "end_of_life_recycled": 85.0,
            "end_of_life_reused": 10.0,
            "end_of_life_disposed": 5.0
        },
        {
            "name": "Copper Wire",
            "category": "Copper",
            "raw_material_input": 50.0,
            "recycled_input_percentage": 60.0,
            "energy_use": 25.8,
            "transport_mode": "Rail",
            "transport_distance": 500.0,
            "water_use": 300.0,
            "waste_generated": 8.0,
            "end_of_life_recycled": 90.0,
            "end_of_life_reused": 5.0,
            "end_of_life_disposed": 5.0
        },
        {
            "name": "Lithium Battery",
            "category": "Electronics",
            "raw_material_input": 200.0,
            "recycled_input_percentage": 30.0,
            "energy_use": 45.5,
            "transport_mode": "Ship",
            "transport_distance": 1200.0,
            "water_use": 800.0,
            "waste_generated": 15.0,
            "end_of_life_recycled": 70.0,
            "end_of_life_reused": 15.0,
            "end_of_life_disposed": 15.0
        }
    ]
    
    created_count = 0
    for product_data in sample_products:
        # Check if product already exists
        existing = await db.products.find_one({
            "name": product_data["name"],
            "company_id": current_user.company_id
        })
        if not existing:
            product = Product(**product_data, company_id=current_user.company_id)
            await db.products.insert_one(product.dict())
            created_count += 1
    
    return {"message": f"Created {created_count} sample products"}

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()