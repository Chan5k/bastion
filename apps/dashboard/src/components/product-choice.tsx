'use client';
import { useEffect, useState } from 'react';
import { selectedProduct, type WorkspaceProduct } from '@/lib/products';
import './product-choice.css';
export function useProductChoice() {
  const [product, setProduct] = useState<WorkspaceProduct>('protect');
  useEffect(() => {
    setProduct(selectedProduct(new URLSearchParams(window.location.search).get('product')));
  }, []);
  return [product, setProduct] as const;
}
export function ProductChoice({
  value,
  onChange,
}: {
  value: WorkspaceProduct;
  onChange: (product: WorkspaceProduct) => void;
}) {
  return (
    <fieldset className="product-choice">
      <legend>Choose your Bastion workspace</legend>
      {[
        ['protect', 'Bastion Protect', 'Protect and license your Java applications.'],
        [
          'sentinel',
          'Bastion Sentinel',
          'Discover vulnerabilities in Java applications and JAR files.',
        ],
      ].map(([id, name, description]) => (
        <label key={id} className={value === id ? 'selected' : ''}>
          <input
            type="radio"
            name="product"
            value={id}
            checked={value === id}
            onChange={() => onChange(selectedProduct(id))}
          />
          <span>
            <strong>{name}</strong>
            <small>{description}</small>
          </span>
        </label>
      ))}
    </fieldset>
  );
}
