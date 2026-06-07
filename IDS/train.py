#!/usr/bin/env python3
import pandas as pd
import joblib
import os
import seaborn as sns
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
from sklearn.model_selection import train_test_split
from imblearn.over_sampling import SMOTE

def train_and_visualize():
    # 1. VERİYİ YÜKLE
    df = pd.read_csv("flow_dataset.csv").drop_duplicates()
    
    # 2. EDA (GÖRSELLEŞTİRME) AŞAMASI
    print("[*] Görselleştirmeler hazırlanıyor...")
    
    # Sınıf Dağılımı
    plt.figure(figsize=(8, 5))
    sns.countplot(x='label', data=df)
    plt.title('Sınıf Dağılımı (Attack Types)')
    plt.show()

    # Korelasyon Isı Haritası
    plt.figure(figsize=(10, 8))
    numeric_df = df.select_dtypes(include=['number']) # Sadece sayısal sütunlar
    sns.heatmap(numeric_df.corr(), cmap='coolwarm', annot=False)
    plt.title('Feature Correlation Heatmap')
    plt.show()

    # 3. EĞİTİM HAZIRLIĞI
    feature_cols = [col for col in df.columns if col != 'label']
    X = df[feature_cols].apply(pd.to_numeric, errors='coerce').fillna(0)
    y = df['label']

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

    # 4. SMOTE (Dengeleme)
    smote = SMOTE(random_state=42, k_neighbors=1) # Küçük veri seti için k_neighbors=1
    X_train, y_train = smote.fit_resample(X_train, y_train)

    # 5. EĞİTİM
    print("[*] Model eğitiliyor...")
    rf = RandomForestClassifier(n_estimators=200, max_depth=15, class_weight='balanced', random_state=42)
    rf.fit(X_train, y_train)

    # 6. SONUÇ
    y_pred = rf.predict(X_test)
    print("\n📊 EĞİTİM RAPORU")
    print(classification_report(y_test, y_pred))
    
    joblib.dump({'model': rf, 'feature_names': feature_cols}, "ids_model.pkl")
    print("[+] Model 'ids_model.pkl' olarak kaydedildi.")

if __name__ == "__main__":
    train_and_visualize()
