"""Products: what a piece of software is and where its advisories come from."""

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from duckcve.auth import SessionDep
from duckcve.models import Installation, Product
from duckcve.schemas import ProductCreate, ProductOut, ProductUpdate

router = APIRouter(prefix="/products", tags=["products"])

_REQUIRED = {"name", "kind"}
_SOURCES = ("github_repo", "nvd_cpe", "osv_package", "keywords")


def _get(session: SessionDep, product_id: int) -> Product:
    product = session.get(Product, product_id)
    if product is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "product not found")
    return product


def _commit(session: SessionDep) -> None:
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a product with this name exists") from exc


@router.get("")
def list_products(session: SessionDep, name: str | None = None) -> list[ProductOut]:
    query = select(Product).order_by(Product.name)
    if name is not None:
        query = query.where(Product.name == name)
    return [ProductOut.model_validate(p) for p in session.scalars(query)]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_product(body: ProductCreate, session: SessionDep) -> ProductOut:
    data = body.model_dump()
    data["keywords"] = data["keywords"] or []
    product = Product(**data)
    session.add(product)
    _commit(session)
    return ProductOut.model_validate(product)


@router.get("/{product_id}")
def get_product(product_id: int, session: SessionDep) -> ProductOut:
    return ProductOut.model_validate(_get(session, product_id))


@router.patch("/{product_id}")
def update_product(product_id: int, body: ProductUpdate, session: SessionDep) -> ProductOut:
    product = _get(session, product_id)
    changes = body.model_dump(exclude_unset=True)
    for field in _REQUIRED & changes.keys():
        if changes[field] is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"'{field}' cannot be null")
    if "keywords" in changes and changes["keywords"] is None:
        changes["keywords"] = []
    for field, value in changes.items():
        setattr(product, field, value)
    if not any(getattr(product, s) for s in _SOURCES):
        session.rollback()
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "a product needs at least one advisory source: "
            "github_repo, nvd_cpe, osv_package or keywords",
        )
    _commit(session)
    return ProductOut.model_validate(product)


@router.delete("/{product_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_product(product_id: int, session: SessionDep) -> Response:
    product = _get(session, product_id)
    in_use = session.scalar(select(Installation.id).where(Installation.product_id == product_id))
    if in_use is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "the product still has installations; delete those first"
        )
    session.delete(product)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
